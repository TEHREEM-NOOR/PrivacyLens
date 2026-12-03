"""PostgreSQL integration tests (Alembic migrations + real SQL persistence).

Skips cleanly if a live PostgreSQL instance is unreachable in the current environment;
never substitutes SQLite for PostgreSQL.
"""

import os
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.main import create_app

PG_URL = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql+psycopg://privacylens:change_me_strong_local_password@127.0.0.1:5432/privacylens",
)


def _postgres_is_reachable() -> bool:
    try:
        engine = create_engine(
            PG_URL,
            pool_pre_ping=True,
            connect_args={"connect_timeout": 2},
        )
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except OperationalError:
        return False


def test_alembic_migrations_and_live_postgres_flow():
    if not _postgres_is_reachable():
        pytest.skip("PostgreSQL instance not reachable at TEST_DATABASE_URL / 127.0.0.1:5432")
    backend_dir = Path(__file__).resolve().parents[2]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    os.environ["DATABASE_URL"] = PG_URL

    command.upgrade(alembic_cfg, "head")

    settings = Settings(
        environment="test",
        database_url=PG_URL,
        jwt_secret_key="test-only-privacylens-jwt-secret-key-at-least-32-chars",
    )
    app = create_app(settings)
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["database"] == "connected"

    email = f"pgtest-{datetime.now(timezone.utc).timestamp()}@example.com"
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "PgPassword123", "full_name": "PG Integration"},
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    site = client.post(
        "/api/v1/websites",
        json={"url": "https://privacylens.test"},
        headers=headers,
    )
    assert site.status_code == 201
    site_id = site.json()["id"]

    ev = client.post(
        "/api/v1/evidence",
        json={
            "target_type": "WEBSITE",
            "target_id": site_id,
            "platform": "WEB",
            "evidence_category": "cookie",
            "evidence_type": "OBSERVED",
            "title": "PG Integration Cookie",
            "description": "Persisted in PostgreSQL",
            "observed_value": {"name": "test_cookie"},
            "normalized_value": "test_cookie",
            "source": "integration_test",
            "source_reference": "https://privacylens.test",
            "detection_method": "browser_cookie_jar",
            "confidence": 1.0,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        },
        headers=headers,
    )
    assert ev.status_code == 201

    # Cleanup test user cascade
    delete_res = client.delete("/api/v1/users/me", headers=headers)
    assert delete_res.status_code == 204


def _upgrade_head() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    os.environ["DATABASE_URL"] = PG_URL
    command.upgrade(alembic_cfg, "head")


def test_live_postgres_scan_schema_persistence_and_isolation():
    """Persist a stubbed scan through the real API and PostgreSQL.

    Chromium is not launched here. The scanner result is injected so this check
    never fetches a public website. Collection against a local page is covered
    by test_scanner_collection_browser.py.
    """
    if not _postgres_is_reachable():
        pytest.skip("PostgreSQL instance not reachable at TEST_DATABASE_URL / 127.0.0.1:5432")

    from fastapi import Depends

    from app.core.config import get_settings
    from app.core.dependencies import get_website_scan_service
    from app.database.session import get_db, get_engine
    from app.repositories.artifact_repository import ArtifactRepository
    from app.repositories.target_repository import TargetRepository
    from app.scanner.url_security import URLSecurityValidator
    from app.services.website_scan_service import WebsiteScanService
    from tests.unit.test_website_scan_api import _result, _successful_collection

    _upgrade_head()
    get_settings.cache_clear()
    get_engine.cache_clear()

    engine = create_engine(PG_URL, pool_pre_ping=True, connect_args={"connect_timeout": 2})
    with engine.connect() as conn:
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        # Head includes the APK analysis revision. The scan checks below still
        # confirm the M2 scan schema was preserved.
        assert version == "0004_apk_analyses"
        checks = conn.execute(
            text(
                """
                SELECT pg_get_constraintdef(oid)
                FROM pg_constraint
                WHERE conrelid = 'scans'::regclass AND contype = 'c'
                """
            )
        ).scalars().all()
        assert any("PARTIALLY_COMPLETED" in definition for definition in checks)
        columns = {
            (row.table_name, row.column_name): row.is_nullable
            for row in conn.execute(
                text(
                    """
                    SELECT table_name, column_name, is_nullable
                    FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name IN ('cookies', 'storage_records', 'network_observations')
                    """
                )
            )
        }
    assert columns[("cookies", "path")] == "YES"
    assert columns[("cookies", "is_secure")] == "YES"
    assert columns[("cookies", "is_http_only")] == "YES"
    assert columns[("network_observations", "party_type")] == "YES"
    assert ("cookies", "value") not in columns
    assert ("storage_records", "value") not in columns
    assert ("network_observations", "request_headers") not in columns
    assert ("network_observations", "response_body") not in columns

    def resolver(hostname: str, _port: int) -> list[str]:
        if hostname == "example.com":
            return ["93.184.216.34"]
        from app.scanner.url_security import default_dns_resolver

        return default_dns_resolver(hostname, _port)

    collection = _successful_collection()

    def override_scan_service(db=Depends(get_db)) -> WebsiteScanService:
        async def runner(url: str):
            assert url.startswith("https://example.com/")
            return _result(collection=collection)

        return WebsiteScanService(
            targets=TargetRepository(db),
            artifacts=ArtifactRepository(db),
            scanner=runner,
            url_validator=URLSecurityValidator(dns_resolver=resolver),
        )

    app = create_app(get_settings())
    app.dependency_overrides[get_website_scan_service] = override_scan_service
    client = TestClient(app)
    created_headers: list[dict[str, str]] = []
    try:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["database"] == "connected"

        stamp = datetime.now(timezone.utc).timestamp()
        owner = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"pg-scan-{stamp}@example.com",
                "password": "PgPassword123",
                "full_name": "PG Scan Owner",
            },
        )
        assert owner.status_code == 201, owner.text
        owner_headers = {"Authorization": f"Bearer {owner.json()['access_token']}"}
        created_headers.append(owner_headers)
        other = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"pg-other-{stamp}@example.com",
                "password": "PgPassword123",
                "full_name": "PG Scan Other",
            },
        )
        assert other.status_code == 201, other.text
        other_headers = {"Authorization": f"Bearer {other.json()['access_token']}"}
        created_headers.append(other_headers)

        assert client.post("/api/v1/scans", json={"url": "https://example.com"}).status_code == 401
        blocked = client.post(
            "/api/v1/scans", json={"url": "http://127.0.0.1/admin"}, headers=owner_headers
        )
        assert blocked.status_code == 400
        assert client.get("/api/v1/websites", headers=owner_headers).json()["total"] == 0

        created = client.post(
            "/api/v1/scans", json={"url": "https://example.com/privacy"}, headers=owner_headers
        )
        assert created.status_code == 201, created.text
        body = created.json()
        scan_id = body["id"]
        assert body["status"] == "COMPLETED"
        assert "QUERYSECRET" not in created.text
        website_id = client.get("/api/v1/websites", headers=owner_headers).json()["items"][0]["id"]

        cookies = client.get(f"/api/v1/scans/{scan_id}/cookies?page_size=10", headers=owner_headers)
        storage = client.get(f"/api/v1/scans/{scan_id}/storage", headers=owner_headers)
        network = client.get(f"/api/v1/scans/{scan_id}/network?page_size=20", headers=owner_headers)
        resources = client.get(f"/api/v1/scans/{scan_id}/resources?page_size=20", headers=owner_headers)
        assessments = client.get(
            f"/api/v1/scans/{scan_id}/assessments?page_size=50", headers=owner_headers
        )
        evidence = client.get(f"/api/v1/scans/{scan_id}/evidence?page_size=50", headers=owner_headers)
        assert cookies.status_code == 200 and cookies.json()["total"] >= 1
        assert storage.status_code == 200 and storage.json()["total"] == 1
        assert network.status_code == 200 and "token=REDACTED" in network.text
        assert "QUERYSECRET" not in network.text
        assert resources.status_code == 200 and resources.json()["total"] >= 1
        assert assessments.status_code == 200
        assessment_types = {item["evidence_type"] for item in assessments.json()["items"]}
        assert "INFERRED" in assessment_types
        assert "UNKNOWN" in assessment_types
        assert evidence.status_code == 200
        evidence_types = {item["evidence_type"] for item in evidence.json()["items"]}
        assert {"OBSERVED", "INFERRED", "UNKNOWN"} <= evidence_types

        history = client.get("/api/v1/scans", headers=owner_headers).json()
        overview = client.get("/api/v1/dashboard/overview", headers=owner_headers).json()
        assert history["total"] == 1
        assert overview["total_scans"] == 1
        assert overview["total_websites"] == 1

        assert client.get(f"/api/v1/scans/{scan_id}", headers=other_headers).status_code == 404
        assert client.get(f"/api/v1/websites/{website_id}", headers=other_headers).status_code == 404
        assert client.get("/api/v1/scans", headers=other_headers).json()["total"] == 0
        assert client.get("/api/v1/dashboard/overview", headers=other_headers).json()["total_scans"] == 0

        with engine.connect() as conn:
            cookie_names = conn.execute(
                text("SELECT name FROM cookies WHERE scan_id = :scan_id"),
                {"scan_id": scan_id},
            ).scalars().all()
            assert cookie_names
            stored_urls = " ".join(
                conn.execute(
                    text("SELECT request_url FROM network_observations WHERE scan_id = :scan_id"),
                    {"scan_id": scan_id},
                ).scalars().all()
            )
            assert "QUERYSECRET" not in stored_urls
            assert "token=REDACTED" in stored_urls
    finally:
        for headers in created_headers:
            client.delete("/api/v1/users/me", headers=headers)
        engine.dispose()


def test_live_postgres_extension_snapshot_consent_and_isolation():
    """Store one extension snapshot in PostgreSQL without launching a browser.

    This is a live database test. It skips when PostgreSQL is unreachable.
    Loopback is accepted here on purpose: the scanner validator would block it,
    and a successful store shows the snapshot API did not use that validator.
    """
    if not _postgres_is_reachable():
        pytest.skip("PostgreSQL instance not reachable at TEST_DATABASE_URL / 127.0.0.1:5432")

    import uuid

    _upgrade_head()
    settings = Settings(
        environment="test",
        database_url=PG_URL,
        jwt_secret_key="test-only-privacylens-jwt-secret-key-at-least-32-chars",
    )
    app = create_app(settings)
    client = TestClient(app)
    engine = create_engine(PG_URL, pool_pre_ping=True)
    created_headers: list[dict[str, str]] = []
    try:
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == (
                "0004_apk_analyses"
            )

        stamp = datetime.now(timezone.utc).timestamp()
        owner = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"snapshot-pg-{stamp}@example.com",
                "password": "PgPassword123",
                "full_name": "Snapshot PG",
            },
        )
        assert owner.status_code == 201, owner.text
        owner_headers = {"Authorization": f"Bearer {owner.json()['access_token']}"}
        created_headers.append(owner_headers)
        owner_id = owner.json()["user"]["id"]

        other = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"snapshot-pg-other-{stamp}@example.com",
                "password": "PgPassword123",
                "full_name": "Snapshot Other",
            },
        )
        assert other.status_code == 201, other.text
        other_headers = {"Authorization": f"Bearer {other.json()['access_token']}"}
        created_headers.append(other_headers)

        denied = client.post(
            "/api/v1/extension/snapshots",
            json={
                "client_snapshot_id": str(uuid.uuid4()),
                "page_url": "http://127.0.0.1:8765/local-page.html?token=PGSECRET&id=1#frag",
                "page_title": "Local",
                "inspected_at": datetime.now(timezone.utc).isoformat(),
                "resource_urls": [
                    "http://127.0.0.1:8765/first-party.js",
                    "http://127.0.0.1:8766/third-party.js?token=PGSECRET",
                ],
            },
            headers=owner_headers,
        )
        assert denied.status_code == 403, denied.text

        granted = client.put(
            "/api/v1/auth/consents/BROWSER_DATA_SYNC",
            json={"granted": True, "policy_version": "1.0"},
            headers=owner_headers,
        )
        assert granted.status_code == 200, granted.text

        client_snapshot_id = str(uuid.uuid4())
        created = client.post(
            "/api/v1/extension/snapshots",
            json={
                "client_snapshot_id": client_snapshot_id,
                "page_url": "http://127.0.0.1:8765/local-page.html?token=PGSECRET&id=1#frag",
                "page_title": "Local",
                "inspected_at": "2026-12-03T10:15:00+00:00",
                "resource_urls": [
                    "http://127.0.0.1:8765/first-party.js",
                    "http://127.0.0.1:8766/third-party.js?token=PGSECRET",
                ],
            },
            headers=owner_headers,
        )
        assert created.status_code == 201, created.text
        created_body = created.json()
        assert created_body["status"] == "accepted"
        assert created_body["page_origin"] == "http://127.0.0.1:8765"
        assert created_body["counts"]["first_party_resources"] == 1
        assert created_body["counts"]["third_party_resources"] == 1
        snapshot_id = created_body["snapshot_id"]

        assert client.get(
            f"/api/v1/extension/snapshots/{snapshot_id}", headers=other_headers
        ).status_code == 404
        history = client.get("/api/v1/extension/snapshots?page=1&page_size=20", headers=owner_headers)
        assert history.status_code == 200, history.text
        assert history.json()["total"] == 1
        assert history.json()["items"][0]["snapshot_id"] == snapshot_id
        assert history.json()["items"][0]["page_origin"] == "http://127.0.0.1:8765"
        assert history.json()["items"][0]["first_party_resources"] == 1
        assert history.json()["items"][0]["third_party_resources"] == 1
        assert "PGSECRET" not in history.text
        other_history = client.get("/api/v1/extension/snapshots", headers=other_headers)
        assert other_history.status_code == 200
        assert other_history.json()["total"] == 0
        assert other_history.json()["items"] == []
        assert client.get("/api/v1/scans", headers=owner_headers).json()["total"] == 0

        with engine.connect() as conn:
            page_url = conn.execute(
                text("SELECT page_url FROM extension_snapshots WHERE id = :snapshot_id"),
                {"snapshot_id": snapshot_id},
            ).scalar_one()
            assert page_url == "http://127.0.0.1:8765/local-page.html?token=REDACTED&id=1"
            assert "PGSECRET" not in page_url
            parties = set(
                conn.execute(
                    text(
                        "SELECT party FROM extension_snapshot_resources WHERE snapshot_id = :snapshot_id"
                    ),
                    {"snapshot_id": snapshot_id},
                ).scalars()
            )
            assert parties == {"first_party", "third_party"}
            evidence_rows = conn.execute(
                text(
                    "SELECT evidence_type, platform, detection_method, scan_id, description "
                    "FROM evidence_records WHERE user_id = :user_id"
                ),
                {"user_id": owner_id},
            ).all()
            assert evidence_rows
            assert {row.evidence_type for row in evidence_rows} == {"OBSERVED"}
            assert {row.platform for row in evidence_rows} == {"BROWSER"}
            assert {row.detection_method for row in evidence_rows} == {"browser_resource_timing"}
            assert all(row.scan_id is None for row in evidence_rows)
            assert all("does not prove" in row.description for row in evidence_rows)
            assert (
                conn.execute(
                    text("SELECT count(*) FROM scans WHERE user_id = :user_id"),
                    {"user_id": owner_id},
                ).scalar_one()
                == 0
            )
            assert (
                conn.execute(
                    text("SELECT count(*) FROM cookies WHERE user_id = :user_id"),
                    {"user_id": owner_id},
                ).scalar_one()
                == 0
            )
            stored_blob = " ".join(
                conn.execute(
                    text(
                        "SELECT page_url FROM extension_snapshots WHERE user_id = :user_id "
                        "UNION ALL "
                        "SELECT sanitized_url FROM extension_snapshot_resources WHERE user_id = :user_id"
                    ),
                    {"user_id": owner_id},
                ).scalars()
            )
            assert "PGSECRET" not in stored_blob
            assert "token=REDACTED" in stored_blob

        revoked = client.put(
            "/api/v1/auth/consents/BROWSER_DATA_SYNC",
            json={"granted": False, "policy_version": "1.0"},
            headers=owner_headers,
        )
        assert revoked.status_code == 200
        blocked = client.post(
            "/api/v1/extension/snapshots",
            json={
                "client_snapshot_id": str(uuid.uuid4()),
                "page_url": "http://127.0.0.1:8765/again",
                "page_title": "Again",
                "inspected_at": "2026-12-03T10:16:00+00:00",
                "resource_urls": [],
            },
            headers=owner_headers,
        )
        assert blocked.status_code == 403
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT count(*) FROM extension_snapshots WHERE user_id = :user_id"),
                    {"user_id": owner_id},
                ).scalar_one()
                == 1
            )
    finally:
        for headers in created_headers:
            client.delete("/api/v1/users/me", headers=headers)
        engine.dispose()


def test_apk_analysis_migration_round_trip_and_owned_upload():
    """Downgrade only the APK revision, restore it, and store one synthetic upload.

    Earlier revisions are not downgraded. The uploaded APK is not written to
    ``scans`` or kept as a file.
    """
    if not _postgres_is_reachable():
        pytest.skip("PostgreSQL instance not reachable at TEST_DATABASE_URL / 127.0.0.1:5432")

    import io

    from tests.helpers.synthetic_axml import compile_manifest, manifest_archive, sparse_manifest_tree
    from tests.helpers.synthetic_dex import build_dex

    backend_dir = Path(__file__).resolve().parents[2]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    os.environ["DATABASE_URL"] = PG_URL
    command.upgrade(alembic_cfg, "head")
    engine = create_engine(PG_URL, pool_pre_ping=True, connect_args={"connect_timeout": 2})
    try:
        command.downgrade(alembic_cfg, "0003_extension_snapshots")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == (
                "0003_extension_snapshots"
            )
            assert conn.execute(text("SELECT to_regclass('public.apk_analyses')")).scalar() is None
            assert conn.execute(text("SELECT to_regclass('public.scans')")).scalar() == "scans"
            column = conn.execute(
                text(
                    """
                    SELECT column_name FROM information_schema.columns
                    WHERE table_name = 'evidence_records' AND column_name = 'apk_analysis_id'
                    """
                )
            ).first()
            assert column is None
        command.upgrade(alembic_cfg, "head")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0004_apk_analyses"
            for table_name in ("apk_analyses", "apk_permission_findings", "apk_sdk_findings"):
                assert conn.execute(
                    text("SELECT to_regclass(:name)"),
                    {"name": f"public.{table_name}"},
                ).scalar() == table_name
            assert (
                conn.execute(
                    text(
                        """
                        SELECT data_type FROM information_schema.columns
                        WHERE table_name = 'apk_analyses' AND column_name = 'sha256'
                        """
                    )
                ).scalar()
                == "character varying"
            )
            blob = conn.execute(
                text(
                    """
                    SELECT column_name FROM information_schema.columns
                    WHERE table_name = 'apk_analyses' AND data_type = 'bytea'
                    """
                )
            ).first()
            assert blob is None

        settings = Settings(
            environment="test",
            database_url=PG_URL,
            jwt_secret_key="test-only-privacylens-jwt-secret-key-at-least-32-chars",
        )
        client = TestClient(create_app(settings))
        stamp = datetime.now(timezone.utc).timestamp()
        owner = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"apk-pg-{stamp}@example.com",
                "password": "PgPassword123",
                "full_name": "APK PG",
            },
        )
        assert owner.status_code == 201, owner.text
        headers = {"Authorization": f"Bearer {owner.json()['access_token']}"}
        other = client.post(
            "/api/v1/auth/register",
            json={
                "email": f"apk-pg-other-{stamp}@example.com",
                "password": "PgPassword123",
                "full_name": "APK PG Other",
            },
        )
        assert other.status_code == 201, other.text
        other_headers = {"Authorization": f"Bearer {other.json()['access_token']}"}
        payload = manifest_archive(
            compile_manifest(sparse_manifest_tree()),
            [("classes.dex", build_dex(["Lcom/example/sparse/Main;"]))],
        )
        uploaded = client.post(
            "/api/v1/mobile/apk-analyses",
            headers=headers,
            files={"file": ("sample.apk", io.BytesIO(payload), "application/octet-stream")},
        )
        assert uploaded.status_code == 201, uploaded.text
        body = uploaded.json()
        assert body["status"] == "COMPLETED"
        assert body["package_name"] == "com.example.sparse"
        hidden = client.get(f"/api/v1/mobile/apk-analyses/{body['id']}", headers=other_headers)
        assert hidden.status_code == 404
        scans = client.get("/api/v1/scans", headers=headers)
        assert scans.status_code == 200
        assert scans.json()["items"] == []
        with engine.connect() as conn:
            stored = conn.execute(
                text("SELECT count(*) FROM apk_analyses WHERE sha256 = :sha256"),
                {"sha256": body["sha256"]},
            ).scalar_one()
            assert stored == 1
            scan_rows = conn.execute(
                text(
                    """
                    SELECT count(*) FROM scans
                    WHERE user_id = (SELECT user_id FROM apk_analyses WHERE id = :id)
                    """
                ),
                {"id": body["id"]},
            ).scalar_one()
            assert scan_rows == 0
        client.delete("/api/v1/users/me", headers=other_headers)
        client.delete("/api/v1/users/me", headers=headers)
    finally:
        command.upgrade(alembic_cfg, "head")
        engine.dispose()
