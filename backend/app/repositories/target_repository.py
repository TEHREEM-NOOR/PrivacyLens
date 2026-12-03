"""Repositories for user-owned Website, MobileApplication, and Scan records."""

import uuid

from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.database.models.scan import Scan
from app.database.models.target import MobileApplication, Website


class TargetRepository:
    """User-scoped queries for websites, mobile apps, and scans."""

    def __init__(self, db: Session) -> None:
        self.db = db

    # --- Websites ---
    def get_website_by_origin(self, user_id: uuid.UUID, normalized_origin: str) -> Website | None:
        return self.db.scalar(
            select(Website).where(
                Website.user_id == user_id,
                Website.normalized_origin == normalized_origin,
            )
        )

    def get_website_owned(self, user_id: uuid.UUID, website_id: uuid.UUID) -> Website | None:
        return self.db.scalar(
            select(Website).where(Website.id == website_id, Website.user_id == user_id)
        )

    def create_website(
        self,
        *,
        user_id: uuid.UUID,
        url: str,
        domain: str,
        normalized_origin: str,
        title: str | None,
    ) -> Website:
        site = Website(
            user_id=user_id,
            url=url,
            domain=domain,
            normalized_origin=normalized_origin,
            title=title,
        )
        self.db.add(site)
        self.db.commit()
        self.db.refresh(site)
        return site

    def list_websites(
        self, user_id: uuid.UUID, page: int = 1, page_size: int = 20
    ) -> tuple[list[Website], int]:
        stmt = select(Website).where(Website.user_id == user_id)
        total = self.db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        items = list(
            self.db.scalars(
                stmt.order_by(desc(Website.created_at))
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
        )
        return items, int(total)

    def delete_website(self, website: Website) -> None:
        self.db.delete(website)
        self.db.commit()

    def count_websites(self, user_id: uuid.UUID) -> int:
        return int(
            self.db.scalar(select(func.count(Website.id)).where(Website.user_id == user_id)) or 0
        )

    # --- Mobile Applications ---
    def get_mobile_app_owned(
        self, user_id: uuid.UUID, app_id: uuid.UUID
    ) -> MobileApplication | None:
        return self.db.scalar(
            select(MobileApplication).where(
                MobileApplication.id == app_id, MobileApplication.user_id == user_id
            )
        )

    def create_mobile_app(
        self,
        *,
        user_id: uuid.UUID,
        package_name: str,
        app_name: str | None,
        platform: str,
        version_name: str | None,
        version_code: int | None,
    ) -> MobileApplication:
        app = MobileApplication(
            user_id=user_id,
            package_name=package_name,
            app_name=app_name,
            platform=platform,
            version_name=version_name,
            version_code=version_code,
        )
        self.db.add(app)
        self.db.commit()
        self.db.refresh(app)
        return app

    def list_mobile_apps(
        self, user_id: uuid.UUID, page: int = 1, page_size: int = 20
    ) -> tuple[list[MobileApplication], int]:
        stmt = select(MobileApplication).where(MobileApplication.user_id == user_id)
        total = self.db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        items = list(
            self.db.scalars(
                stmt.order_by(desc(MobileApplication.created_at))
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
        )
        return items, int(total)

    def delete_mobile_app(self, app: MobileApplication) -> None:
        self.db.delete(app)
        self.db.commit()

    def count_mobile_apps(self, user_id: uuid.UUID) -> int:
        return int(
            self.db.scalar(
                select(func.count(MobileApplication.id)).where(
                    MobileApplication.user_id == user_id
                )
            )
            or 0
        )

    # --- Scans ---
    def list_scans(
        self, user_id: uuid.UUID, page: int = 1, page_size: int = 20
    ) -> tuple[list[Scan], int]:
        stmt = select(Scan).where(Scan.user_id == user_id)
        total = self.db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        items = list(
            self.db.scalars(
                stmt.order_by(desc(Scan.created_at))
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
        )
        return items, int(total)

    def get_scan_owned(self, user_id: uuid.UUID, scan_id: uuid.UUID) -> Scan | None:
        return self.db.scalar(
            select(Scan).where(Scan.id == scan_id, Scan.user_id == user_id)
        )

    def create_scan(
        self,
        *,
        user_id: uuid.UUID,
        target_type: str,
        target_id: uuid.UUID,
        scan_type: str,
        status: str,
        summary_metrics: dict | None = None,
    ) -> Scan:
        scan = Scan(
            user_id=user_id,
            target_type=target_type,
            target_id=target_id,
            scan_type=scan_type,
            status=status,
            summary_metrics=summary_metrics or {},
        )
        self.db.add(scan)
        self.db.commit()
        self.db.refresh(scan)
        return scan

    def save_scan(self, scan: Scan) -> Scan:
        self.db.add(scan)
        self.db.commit()
        self.db.refresh(scan)
        return scan

    def count_scans(self, user_id: uuid.UUID) -> int:
        return int(
            self.db.scalar(select(func.count(Scan.id)).where(Scan.user_id == user_id)) or 0
        )
