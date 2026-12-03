"""Shared test fixtures and clean in-memory repository fakes (never substituting SQLite)."""

import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault(
    "JWT_SECRET_KEY",
    "test-only-privacylens-jwt-secret-key-at-least-32-chars",
)
os.environ.setdefault("ENVIRONMENT", "test")

from app.core.config import Settings
from app.core.dependencies import (
    AuthenticatedPrincipal,
    get_apk_analysis_service,
    get_auth_service,
    get_consent_service,
    get_current_principal,
    get_dashboard_service,
    get_evidence_service,
    get_extension_snapshot_service,
    get_target_service,
    get_website_scan_service,
)
from app.core.security import TokenError, decode_token
from app.evidence.schemas import EvidenceCreate
from app.main import create_app
from app.repositories.apk_analysis_repository import MemoryApkAnalysisRepository
from app.services.apk_analysis_service import ApkAnalysisService
from app.services.auth_service import AuthService
from app.services.consent_service import ConsentService
from app.services.extension_snapshot_service import ExtensionSnapshotService
from app.services.dashboard_service import DashboardService
from app.services.evidence_service import EvidenceService
from app.scanner.url_security import URLSecurityValidator
from app.services.target_service import TargetService
from app.services.website_scan_service import WebsiteScanService


@dataclass
class FakeStore:
    """In-memory relational store used strictly for unit tests of services and routers."""

    users: dict[uuid.UUID, Any] = field(default_factory=dict)
    revoked_jtis: set[str] = field(default_factory=set)
    consents: dict[tuple[uuid.UUID, str], Any] = field(default_factory=dict)
    consent_history: list[Any] = field(default_factory=list)
    websites: dict[uuid.UUID, Any] = field(default_factory=dict)
    mobile_apps: dict[uuid.UUID, Any] = field(default_factory=dict)
    scans: dict[uuid.UUID, Any] = field(default_factory=dict)
    evidence: dict[uuid.UUID, Any] = field(default_factory=dict)
    cookies: dict[uuid.UUID, Any] = field(default_factory=dict)
    storage_records: dict[uuid.UUID, Any] = field(default_factory=dict)
    network_observations: dict[uuid.UUID, Any] = field(default_factory=dict)
    tracker_domains: dict[str, Any] = field(default_factory=dict)
    extension_snapshots: dict[uuid.UUID, Any] = field(default_factory=dict)
    extension_snapshot_resources: dict[uuid.UUID, Any] = field(default_factory=dict)


class FakeUserRepository:
    def __init__(self, store: FakeStore) -> None:
        self.store = store

    def get_by_id(self, user_id: uuid.UUID):
        return self.store.users.get(user_id)

    def get_by_email(self, email: str):
        target = email.strip().lower()
        return next((u for u in self.store.users.values() if u.email == target), None)

    def create(self, *, email: str, hashed_password: str, full_name: str):
        now = datetime.now(timezone.utc)
        user = SimpleNamespace(
            id=uuid.uuid4(),
            email=email.strip().lower(),
            hashed_password=hashed_password,
            full_name=full_name,
            role="user",
            is_active=True,
            retention_days=90,
            created_at=now,
            updated_at=now,
        )
        self.store.users[user.id] = user
        return user

    def update(self, user, *, full_name=None, retention_days=None):
        if full_name is not None:
            user.full_name = full_name
        if retention_days is not None:
            user.retention_days = retention_days
        user.updated_at = datetime.now(timezone.utc)
        return user

    def delete(self, user) -> None:
        self.store.users.pop(user.id, None)

    def is_token_revoked(self, jti: str) -> bool:
        return jti in self.store.revoked_jtis

    def revoke_token(self, *, jti: str, user_id: uuid.UUID, token_type: str, expires_at: datetime):
        self.store.revoked_jtis.add(jti)


class FakeConsentRepository:
    def __init__(self, store: FakeStore) -> None:
        self.store = store

    def list_for_user(self, user_id: uuid.UUID):
        return [c for (uid, _), c in self.store.consents.items() if uid == user_id]

    def get_by_category(self, user_id: uuid.UUID, category: str):
        return self.store.consents.get((user_id, category))

    def upsert_consent(
        self, *, user_id: uuid.UUID, category: str, granted: bool, policy_version: str, purpose: str
    ):
        now = datetime.now(timezone.utc)
        record = SimpleNamespace(
            id=uuid.uuid4(),
            user_id=user_id,
            category=category,
            granted=granted,
            policy_version=policy_version,
            purpose=purpose,
            decided_at=now,
        )
        self.store.consents[(user_id, category)] = record
        self.store.consent_history.insert(
            0,
            SimpleNamespace(
                id=uuid.uuid4(),
                user_id=user_id,
                category=category,
                granted=granted,
                policy_version=policy_version,
                purpose=purpose,
                recorded_at=now,
            ),
        )
        return record

    def list_history(self, user_id: uuid.UUID, limit: int = 50):
        return [h for h in self.store.consent_history if h.user_id == user_id][:limit]


class FakeTargetRepository:
    def __init__(self, store: FakeStore) -> None:
        self.store = store

    def get_website_by_origin(self, user_id: uuid.UUID, normalized_origin: str):
        return next(
            (
                w
                for w in self.store.websites.values()
                if w.user_id == user_id and w.normalized_origin == normalized_origin
            ),
            None,
        )

    def get_website_owned(self, user_id: uuid.UUID, website_id: uuid.UUID):
        site = self.store.websites.get(website_id)
        return site if site and site.user_id == user_id else None

    def create_website(
        self, *, user_id: uuid.UUID, url: str, domain: str, normalized_origin: str, title: str | None
    ):
        now = datetime.now(timezone.utc)
        site = SimpleNamespace(
            id=uuid.uuid4(),
            user_id=user_id,
            url=url,
            domain=domain,
            normalized_origin=normalized_origin,
            title=title,
            created_at=now,
            updated_at=now,
        )
        self.store.websites[site.id] = site
        return site

    def list_websites(self, user_id: uuid.UUID, page: int = 1, page_size: int = 20):
        items = [w for w in self.store.websites.values() if w.user_id == user_id]
        start = (page - 1) * page_size
        return items[start : start + page_size], len(items)

    def delete_website(self, website):
        self.store.websites.pop(website.id, None)

    def count_websites(self, user_id: uuid.UUID) -> int:
        return sum(1 for w in self.store.websites.values() if w.user_id == user_id)

    def get_mobile_app_owned(self, user_id: uuid.UUID, app_id: uuid.UUID):
        app = self.store.mobile_apps.get(app_id)
        return app if app and app.user_id == user_id else None

    def create_mobile_app(
        self, *, user_id: uuid.UUID, package_name: str, app_name, platform: str, version_name, version_code
    ):
        now = datetime.now(timezone.utc)
        app = SimpleNamespace(
            id=uuid.uuid4(),
            user_id=user_id,
            package_name=package_name,
            app_name=app_name,
            platform=platform,
            version_name=version_name,
            version_code=version_code,
            min_sdk=None,
            target_sdk=None,
            sha256_hash=None,
            file_size_bytes=None,
            created_at=now,
            updated_at=now,
        )
        self.store.mobile_apps[app.id] = app
        return app

    def list_mobile_apps(self, user_id: uuid.UUID, page: int = 1, page_size: int = 20):
        items = [a for a in self.store.mobile_apps.values() if a.user_id == user_id]
        start = (page - 1) * page_size
        return items[start : start + page_size], len(items)

    def delete_mobile_app(self, app):
        self.store.mobile_apps.pop(app.id, None)

    def count_mobile_apps(self, user_id: uuid.UUID) -> int:
        return sum(1 for a in self.store.mobile_apps.values() if a.user_id == user_id)

    def list_scans(self, user_id: uuid.UUID, page: int = 1, page_size: int = 20):
        items = [s for s in self.store.scans.values() if s.user_id == user_id]
        items.sort(key=lambda scan: scan.created_at, reverse=True)
        start = (page - 1) * page_size
        return items[start : start + page_size], len(items)

    def create_scan(
        self,
        *,
        user_id: uuid.UUID,
        target_type: str,
        target_id: uuid.UUID,
        scan_type: str,
        status: str,
        summary_metrics: dict | None = None,
    ):
        now = datetime.now(timezone.utc)
        scan = SimpleNamespace(
            id=uuid.uuid4(),
            user_id=user_id,
            target_type=target_type,
            target_id=target_id,
            scan_type=scan_type,
            status=status,
            error_message=None,
            started_at=None,
            completed_at=None,
            summary_metrics=summary_metrics or {},
            created_at=now,
            updated_at=now,
        )
        self.store.scans[scan.id] = scan
        return scan

    def save_scan(self, scan):
        scan.updated_at = datetime.now(timezone.utc)
        self.store.scans[scan.id] = scan
        return scan

    def get_scan_owned(self, user_id: uuid.UUID, scan_id: uuid.UUID):
        scan = self.store.scans.get(scan_id)
        return scan if scan and scan.user_id == user_id else None

    def count_scans(self, user_id: uuid.UUID) -> int:
        return sum(1 for s in self.store.scans.values() if s.user_id == user_id)


class FakeArtifactRepository:
    """In-memory scan artifact store with the same replace and list behavior as PostgreSQL."""

    def __init__(self, store: FakeStore) -> None:
        self.store = store

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def replace_scan_results(
        self,
        *,
        user_id: uuid.UUID,
        scan_id: uuid.UUID,
        website_id: uuid.UUID,
        cookies: list[dict],
        storage: list[dict],
        network: list[dict],
        evidence: list[Any],
    ) -> None:
        from app.services.scan_persistence import OBSERVATION_SOURCE, TRACKER_SOURCE

        self.store.cookies = {
            key: value for key, value in self.store.cookies.items() if value.scan_id != scan_id
        }
        self.store.storage_records = {
            key: value for key, value in self.store.storage_records.items() if value.scan_id != scan_id
        }
        self.store.network_observations = {
            key: value
            for key, value in self.store.network_observations.items()
            if value.scan_id != scan_id
        }
        self.store.evidence = {
            key: value
            for key, value in self.store.evidence.items()
            if not (
                value.scan_id == scan_id and value.source in {OBSERVATION_SOURCE, TRACKER_SOURCE}
            )
        }
        now = datetime.now(timezone.utc)
        domain_ids: dict[str, uuid.UUID] = {}
        for row in [*cookies, *network]:
            domain = row.get("tracker_domain")
            if isinstance(domain, str) and domain not in self.store.tracker_domains:
                self.store.tracker_domains[domain] = SimpleNamespace(id=uuid.uuid4(), domain=domain)
            if isinstance(domain, str):
                domain_ids[domain] = self.store.tracker_domains[domain].id
        for row in cookies:
            item = SimpleNamespace(
                id=uuid.uuid4(),
                user_id=user_id,
                scan_id=scan_id,
                website_id=website_id,
                tracker_domain_id=domain_ids.get(row.get("tracker_domain")),
                created_at=now,
                updated_at=now,
                **{key: value for key, value in row.items() if key != "tracker_domain"},
            )
            self.store.cookies[item.id] = item
        for row in storage:
            item = SimpleNamespace(
                id=uuid.uuid4(),
                user_id=user_id,
                scan_id=scan_id,
                website_id=website_id,
                created_at=now,
                updated_at=now,
                **row,
            )
            self.store.storage_records[item.id] = item
        for row in network:
            item = SimpleNamespace(
                id=uuid.uuid4(),
                user_id=user_id,
                scan_id=scan_id,
                website_id=website_id,
                tracker_domain_id=domain_ids.get(row.get("tracker_domain")),
                created_at=now,
                updated_at=now,
                **{key: value for key, value in row.items() if key != "tracker_domain"},
            )
            self.store.network_observations[item.id] = item
        for payload in evidence:
            record = SimpleNamespace(
                id=uuid.uuid4(),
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
                created_at=now,
                additional_metadata=payload.additional_metadata,
            )
            self.store.evidence[record.id] = record

    def list_cookies(self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int):
        return self._page(self.store.cookies, user_id, scan_id, page, page_size, "name")

    def list_storage(self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int):
        return self._page(self.store.storage_records, user_id, scan_id, page, page_size, "key_name")

    def list_network(
        self,
        *,
        user_id: uuid.UUID,
        scan_id: uuid.UUID,
        page: int,
        page_size: int,
        resource_types: frozenset[str] | None = None,
    ):
        items = [
            item
            for item in self.store.network_observations.values()
            if item.user_id == user_id and item.scan_id == scan_id
        ]
        if resource_types is not None:
            items = [item for item in items if item.resource_type in resource_types]
        items.sort(key=lambda item: (item.destination_domain, str(item.id)))
        total = len(items)
        start = (page - 1) * page_size
        return items[start : start + page_size], total

    def list_evidence(
        self,
        *,
        user_id: uuid.UUID,
        scan_id: uuid.UUID,
        page: int,
        page_size: int,
        category: str | None = None,
    ):
        items = [
            item
            for item in self.store.evidence.values()
            if item.user_id == user_id and item.scan_id == scan_id
        ]
        if category is not None:
            items = [item for item in items if item.evidence_category == category]
        items.sort(key=lambda item: item.observed_at, reverse=True)
        total = len(items)
        start = (page - 1) * page_size
        return items[start : start + page_size], total

    def _page(self, bucket, user_id, scan_id, page, page_size, sort_attr):
        items = [
            item for item in bucket.values() if item.user_id == user_id and item.scan_id == scan_id
        ]
        items.sort(key=lambda item: (getattr(item, sort_attr), str(item.id)))
        total = len(items)
        start = (page - 1) * page_size
        return items[start : start + page_size], total


class FakeEvidenceRepository:
    def __init__(self, store: FakeStore) -> None:
        self.store = store

    def create(self, *, user_id: uuid.UUID, payload: EvidenceCreate):
        now = datetime.now(timezone.utc)
        rec = SimpleNamespace(
            id=uuid.uuid4(),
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
            created_at=now,
            additional_metadata=payload.additional_metadata,
        )
        self.store.evidence[rec.id] = rec
        return rec

    def get_owned_by_id(self, *, user_id: uuid.UUID, evidence_id: uuid.UUID):
        rec = self.store.evidence.get(evidence_id)
        return rec if rec and rec.user_id == user_id else None

    def list_filtered(
        self,
        *,
        user_id: uuid.UUID,
        target_type=None,
        target_id=None,
        platform=None,
        evidence_type=None,
        evidence_category=None,
        date_from=None,
        date_to=None,
        page: int = 1,
        page_size: int = 20,
    ):
        items = [r for r in self.store.evidence.values() if r.user_id == user_id]
        if target_type:
            items = [r for r in items if r.target_type == target_type]
        if target_id:
            items = [r for r in items if r.target_id == target_id]
        if platform:
            items = [r for r in items if r.platform == platform]
        if evidence_type:
            items = [r for r in items if r.evidence_type == evidence_type]
        if evidence_category:
            items = [r for r in items if r.evidence_category == evidence_category]
        if date_from:
            items = [r for r in items if r.observed_at >= date_from]
        if date_to:
            items = [r for r in items if r.observed_at <= date_to]
        items.sort(key=lambda r: (r.observed_at, r.created_at), reverse=True)
        total = len(items)
        start = (page - 1) * page_size
        return items[start : start + page_size], total

    def summarize_for_user(self, user_id: uuid.UUID):
        items = [r for r in self.store.evidence.values() if r.user_id == user_id]
        by_type: dict[str, int] = {}
        by_platform: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for item in items:
            by_type[item.evidence_type] = by_type.get(item.evidence_type, 0) + 1
            by_platform[item.platform] = by_platform.get(item.platform, 0) + 1
            by_category[item.evidence_category] = by_category.get(item.evidence_category, 0) + 1
        return {
            "total": len(items),
            "by_evidence_type": by_type,
            "by_platform": by_platform,
            "by_category": by_category,
        }


class FakeExtensionSnapshotRepository:
    """In-memory snapshot store. Evidence rows share the evidence bucket."""

    def __init__(self, store: FakeStore) -> None:
        self.store = store

    def get_by_client_id(self, user_id: uuid.UUID, client_snapshot_id: uuid.UUID):
        return next(
            (
                row
                for row in self.store.extension_snapshots.values()
                if row.user_id == user_id and row.client_snapshot_id == client_snapshot_id
            ),
            None,
        )

    def get_owned(self, user_id: uuid.UUID, snapshot_id: uuid.UUID):
        row = self.store.extension_snapshots.get(snapshot_id)
        return row if row and row.user_id == user_id else None

    def list_owned(self, user_id: uuid.UUID, *, page: int, page_size: int):
        rows = [row for row in self.store.extension_snapshots.values() if row.user_id == user_id]
        rows.sort(key=lambda row: (row.inspected_at, row.created_at), reverse=True)
        start = (page - 1) * page_size
        return rows[start : start + page_size], len(rows)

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
    ):
        existing = self.get_by_client_id(user_id, client_snapshot_id)
        if existing is not None:
            return existing, False
        now = datetime.now(timezone.utc)
        stored_resources = []
        for item in resources:
            resource = SimpleNamespace(
                id=uuid.uuid4(),
                snapshot_id=snapshot_id,
                user_id=user_id,
                origin=item["origin"],
                sanitized_url=item["sanitized_url"],
                party=item["party"],
            )
            self.store.extension_snapshot_resources[resource.id] = resource
            stored_resources.append(resource)
        snapshot = SimpleNamespace(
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
            resources=stored_resources,
            created_at=now,
            updated_at=now,
        )
        self.store.extension_snapshots[snapshot.id] = snapshot
        for payload in evidence:
            record = SimpleNamespace(
                id=uuid.uuid4(),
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
                created_at=now,
                additional_metadata=payload.additional_metadata,
            )
            self.store.evidence[record.id] = record
        return snapshot, True


@pytest.fixture()
def test_settings() -> Settings:
    return Settings(
        environment="test",
        jwt_secret_key="test-only-privacylens-jwt-secret-key-at-least-32-chars",
        database_url="postgresql+psycopg://privacylens:test@127.0.0.1:5432/privacylens",
    )


@pytest.fixture()
def unit_client(test_settings: Settings) -> TestClient:
    """FastAPI TestClient backed by in-memory repository fakes."""
    store = FakeStore()
    app = create_app(test_settings)

    from fastapi import Depends, HTTPException, status
    from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

    bearer = HTTPBearer(auto_error=False)

    def override_auth_service() -> AuthService:
        return AuthService(FakeUserRepository(store), test_settings)

    def override_consent_service() -> ConsentService:
        return ConsentService(FakeConsentRepository(store))

    def override_target_service() -> TargetService:
        return TargetService(FakeTargetRepository(store))

    def override_evidence_service() -> EvidenceService:
        return EvidenceService(FakeEvidenceRepository(store), FakeTargetRepository(store))

    def override_dashboard_service() -> DashboardService:
        return DashboardService(FakeTargetRepository(store), FakeEvidenceRepository(store))

    def override_extension_snapshot_service() -> ExtensionSnapshotService:
        return ExtensionSnapshotService(
            consents=ConsentService(FakeConsentRepository(store)),
            targets=FakeTargetRepository(store),
            snapshots=FakeExtensionSnapshotRepository(store),
        )

    async def default_scan_runner(_url: str):
        raise AssertionError("Test did not set a website scan runner.")

    app.state.website_scan_runner = default_scan_runner
    app.state.test_store = store
    app.state.apk_analyses = MemoryApkAnalysisRepository()
    app.state.apk_container_limits = None
    app.state.apk_temp_dir = None

    def override_apk_analysis_service() -> ApkAnalysisService:
        return ApkAnalysisService(
            app.state.apk_analyses,
            container_limits=app.state.apk_container_limits,
            temp_dir=app.state.apk_temp_dir,
        )

    def override_website_scan_service() -> WebsiteScanService:
        return WebsiteScanService(
            targets=FakeTargetRepository(store),
            artifacts=FakeArtifactRepository(store),
            scanner=app.state.website_scan_runner,
            url_validator=URLSecurityValidator(dns_resolver=lambda _host, _port: ["93.184.216.34"]),
        )

    def override_principal(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    ) -> AuthenticatedPrincipal:
        if credentials is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token")
        try:
            claims = decode_token(credentials.credentials, test_settings, expected_type="access")
        except TokenError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        user_repo = FakeUserRepository(store)
        if user_repo.is_token_revoked(claims.jti):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")
        user = user_repo.get_by_id(uuid.UUID(claims.sub))
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
        return AuthenticatedPrincipal(user=user, claims=claims)

    app.dependency_overrides[get_auth_service] = override_auth_service
    app.dependency_overrides[get_consent_service] = override_consent_service
    app.dependency_overrides[get_target_service] = override_target_service
    app.dependency_overrides[get_evidence_service] = override_evidence_service
    app.dependency_overrides[get_dashboard_service] = override_dashboard_service
    app.dependency_overrides[get_extension_snapshot_service] = override_extension_snapshot_service
    app.dependency_overrides[get_website_scan_service] = override_website_scan_service
    app.dependency_overrides[get_apk_analysis_service] = override_apk_analysis_service
    app.dependency_overrides[get_current_principal] = override_principal

    return TestClient(app)
