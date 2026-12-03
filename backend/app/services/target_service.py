"""Service for managing user-owned websites, mobile applications, and scans."""

import uuid
from urllib.parse import urlparse

from app.repositories.target_repository import TargetRepository
from app.schemas.targets import (
    MobileAppCreate,
    MobileAppResponse,
    ScanResponse,
    WebsiteCreate,
    WebsiteResponse,
)


def to_scan_response(scan: object) -> ScanResponse:
    """Copy hostname fields out of summary metrics for list and detail responses."""
    response = ScanResponse.model_validate(scan)
    metrics = getattr(scan, "summary_metrics", None) or {}
    domain = metrics.get("website_domain")
    url = metrics.get("website_url")
    return response.model_copy(
        update={
            "website_domain": domain if isinstance(domain, str) else None,
            "website_url": url if isinstance(url, str) else None,
        }
    )
from app.services.exceptions import ConflictError, NotFoundError


class TargetService:
    """Handles target registration and user-isolated queries."""

    def __init__(self, repo: TargetRepository) -> None:
        self.repo = repo

    @staticmethod
    def _normalize_website(url: str) -> tuple[str, str]:
        parsed = urlparse(url.strip())
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            origin = f"{scheme}://{hostname}:{port}"
        else:
            origin = f"{scheme}://{hostname}"
        return hostname, origin

    def create_website(self, *, user_id: uuid.UUID, payload: WebsiteCreate) -> WebsiteResponse:
        domain, origin = self._normalize_website(payload.url)
        existing = self.repo.get_website_by_origin(user_id, origin)
        if existing is not None:
            raise ConflictError(f"Website origin '{origin}' is already registered.")
        site = self.repo.create_website(
            user_id=user_id,
            url=payload.url,
            domain=domain,
            normalized_origin=origin,
            title=payload.title,
        )
        return WebsiteResponse.model_validate(site)

    def list_websites(
        self, *, user_id: uuid.UUID, page: int = 1, page_size: int = 20
    ) -> tuple[list[WebsiteResponse], int]:
        items, total = self.repo.list_websites(user_id, page=page, page_size=page_size)
        return [WebsiteResponse.model_validate(item) for item in items], total

    def get_website(self, *, user_id: uuid.UUID, website_id: uuid.UUID) -> WebsiteResponse:
        site = self.repo.get_website_owned(user_id, website_id)
        if site is None:
            raise NotFoundError("Website not found.")
        return WebsiteResponse.model_validate(site)

    def delete_website(self, *, user_id: uuid.UUID, website_id: uuid.UUID) -> None:
        site = self.repo.get_website_owned(user_id, website_id)
        if site is None:
            raise NotFoundError("Website not found.")
        self.repo.delete_website(site)

    def create_mobile_app(
        self, *, user_id: uuid.UUID, payload: MobileAppCreate
    ) -> MobileAppResponse:
        app = self.repo.create_mobile_app(
            user_id=user_id,
            package_name=payload.package_name,
            app_name=payload.app_name,
            platform=payload.platform.upper(),
            version_name=payload.version_name,
            version_code=payload.version_code,
        )
        return MobileAppResponse.model_validate(app)

    def list_mobile_apps(
        self, *, user_id: uuid.UUID, page: int = 1, page_size: int = 20
    ) -> tuple[list[MobileAppResponse], int]:
        items, total = self.repo.list_mobile_apps(user_id, page=page, page_size=page_size)
        return [MobileAppResponse.model_validate(item) for item in items], total

    def get_mobile_app(self, *, user_id: uuid.UUID, app_id: uuid.UUID) -> MobileAppResponse:
        app = self.repo.get_mobile_app_owned(user_id, app_id)
        if app is None:
            raise NotFoundError("Mobile application not found.")
        return MobileAppResponse.model_validate(app)

    def delete_mobile_app(self, *, user_id: uuid.UUID, app_id: uuid.UUID) -> None:
        app = self.repo.get_mobile_app_owned(user_id, app_id)
        if app is None:
            raise NotFoundError("Mobile application not found.")
        self.repo.delete_mobile_app(app)

    def list_scans(
        self, *, user_id: uuid.UUID, page: int = 1, page_size: int = 20
    ) -> tuple[list[ScanResponse], int]:
        items, total = self.repo.list_scans(user_id, page=page, page_size=page_size)
        return [to_scan_response(item) for item in items], total

    def get_scan(self, *, user_id: uuid.UUID, scan_id: uuid.UUID) -> ScanResponse:
        scan = self.repo.get_scan_owned(user_id, scan_id)
        if scan is None:
            raise NotFoundError("Scan record not found.")
        return to_scan_response(scan)
