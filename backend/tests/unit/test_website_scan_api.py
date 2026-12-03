"""API tests for M2-T04 website scans.

Browser execution is replaced with an in-memory scanner result. These tests do
not claim that Chromium launched.
"""

from datetime import datetime, timezone

from app.intelligence.trackers.engine import TrackerIntelligenceEngine
from app.scanner.base import ScanExecutionResult
from app.scanner.observations import (
    CollectorFailureRecord,
    CookieObservation,
    ExternalResourceObservation,
    NetworkRequestObservation,
    StorageObservation,
    WebsiteCollectionResult,
)
from app.services.scan_persistence import OBSERVATION_SOURCE
from tests.conftest import FakeArtifactRepository

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


def _register(client, email: str):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "SecurePass123", "full_name": "Scan Tester"},
    )
    assert response.status_code == 201, response.text
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _cookie(
    domain: str | None,
    *,
    name: str | None = "_ga",
    secure: str = "true",
    path: str | None = "/",
) -> CookieObservation:
    return CookieObservation(
        name=name,
        name_status="observed" if name else "unavailable",
        domain=domain,
        domain_status="observed" if domain else "unavailable",
        path=path,
        path_status="observed" if path else "unavailable",
        expires_at=None,
        secure=secure,  # type: ignore[arg-type]
        http_only="unknown",
        same_site=None,
        same_site_status="unavailable",
        persistence_type="persistent",
        party_type="third_party" if domain and "example.com" not in domain else "first_party",
        observed_at=NOW,
    )


def _request(
    hostname: str | None, *, resource_type: str = "script", url: str | None = None
) -> NetworkRequestObservation:
    return NetworkRequestObservation(
        request_url=url if url is not None else (f"https://{hostname}/app.js" if hostname else None),
        hostname=hostname,
        http_method="GET",
        resource_type=resource_type,
        initiator=None,
        initiator_status="unavailable",
        party_type="third_party" if hostname and hostname != "example.com" else "first_party",
        status_code=200,
        response_observed=True,
        observed_at=NOW,
    )


def _collection(**kwargs: object) -> WebsiteCollectionResult:
    payload: dict[str, object] = {
        "scan_id": "collection-test",
        "target_url": "https://example.com/privacy",
        "target_hostname": "example.com",
        "cookies": [],
        "storage": [],
        "network": [],
        "external_resources": [],
        "collector_errors": [],
        "truncated": {},
        "limitations": ["Cookie values are never collected."],
    }
    payload.update(kwargs)
    return WebsiteCollectionResult.model_validate(payload)


def _result(status: str = "COMPLETED", collection=None, **kwargs: object) -> ScanExecutionResult:
    payload = collection if collection is not None else _collection()
    intelligence = kwargs.pop("tracker_intelligence", None)
    if intelligence is None and payload is not None and "tracker_intelligence" not in kwargs:
        intelligence = TrackerIntelligenceEngine().assess(payload)
    return ScanExecutionResult(
        scan_id="runner",
        status=status,
        requested_url="https://example.com/privacy",
        final_url="https://example.com/privacy",
        http_status=200,
        collection=payload,
        tracker_intelligence=intelligence,  # type: ignore[arg-type]
        **kwargs,  # type: ignore[arg-type]
    )


def _successful_collection() -> WebsiteCollectionResult:
    return _collection(
        cookies=[
            _cookie(".google-analytics.com", secure="unknown", path=None),
            _cookie("example.com", name="_ga", secure="true"),
            _cookie(None, name=None),
        ],
        storage=[
            StorageObservation(
                storage_type="local_storage",
                key_name="theme",
                key_name_status="observed",
                key_name_sensitivity="not_flagged",
                origin="https://example.com",
                frame_url="https://example.com/privacy",
                target_url="https://example.com/privacy",
                target_hostname="example.com",
                scan_id="collection-test",
                observed_at=NOW,
                is_accessible=True,
                entry_state="key",
                value_length=5,
            )
        ],
        network=[
            _request("www.google-analytics.com"),
            _request("example.com", resource_type="document", url="https://example.com/privacy"),
            _request(
                "cdn.example",
                url="https://cdn.example/pixel.gif?token=QUERYSECRET&utm_source=newsletter",
                resource_type="image",
            ),
        ],
        external_resources=[
            ExternalResourceObservation(
                resource_url="https://cdnjs.cloudflare.com/ajax/libs/library.js",
                hostname="cdnjs.cloudflare.com",
                resource_type="script",
                party_type="third_party",
                observed_at=NOW,
            )
        ],
    )


def test_scan_requires_authentication_and_rejects_unsafe_urls(unit_client):
    assert unit_client.post("/api/v1/scans", json={"url": "https://example.com"}).status_code == 401

    headers = _register(unit_client, "scan-auth@example.com")
    called = {"count": 0}

    async def runner(_url: str):
        called["count"] += 1
        return _result()

    unit_client.app.state.website_scan_runner = runner
    blocked = unit_client.post("/api/v1/scans", json={"url": "http://127.0.0.1/admin"}, headers=headers)
    assert blocked.status_code == 400
    assert called["count"] == 0
    invalid = unit_client.post("/api/v1/scans", json={"url": "javascript:alert(1)"}, headers=headers)
    assert invalid.status_code == 422
    extra = unit_client.post(
        "/api/v1/scans",
        json={"url": "https://example.com", "user_id": "00000000-0000-0000-0000-000000000099"},
        headers=headers,
    )
    assert extra.status_code == 422
    assert unit_client.get("/api/v1/websites", headers=headers).json()["total"] == 0


def test_successful_scan_persists_observations_assessments_and_history(unit_client):
    headers = _register(unit_client, "scan-ok@example.com")
    store = unit_client.app.state.test_store

    async def runner(url: str):
        assert url.startswith("https://example.com/")
        scan = next(item for item in store.scans.values() if item.status == "RUNNING")
        assert scan.started_at is not None
        return _result(collection=_successful_collection())

    unit_client.app.state.website_scan_runner = runner
    created = unit_client.post("/api/v1/scans", json={"url": "https://example.com/privacy"}, headers=headers)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["status"] == "COMPLETED"
    assert body["website_domain"] == "example.com"
    assert body["error_message"] is None
    assert body["summary_metrics"]["persisted_cookies"] == 2
    assert body["summary_metrics"]["omitted_cookies"] == 1
    assert body["summary_metrics"]["persisted_network"] == 4
    assert body["summary_metrics"]["known_tracker_count"] >= 1
    assert body["summary_metrics"]["unknown_domain_count"] >= 1
    assert body["summary_metrics"]["personal_data_transmission"] == "not_determined"
    scan_id = body["id"]

    again = unit_client.post("/api/v1/scans", json={"url": "https://example.com/other"}, headers=headers)
    assert again.status_code == 201
    assert unit_client.get("/api/v1/websites", headers=headers).json()["total"] == 1

    cookie_page = unit_client.get(
        f"/api/v1/scans/{scan_id}/cookies?page=1&page_size=1", headers=headers
    ).json()
    assert cookie_page["total"] == 2
    assert len(cookie_page["items"]) == 1
    stored = {
        item["domain"]: item
        for item in unit_client.get(f"/api/v1/scans/{scan_id}/cookies?page_size=10", headers=headers).json()[
            "items"
        ]
    }
    assert stored["google-analytics.com"]["is_secure"] is None
    assert stored["google-analytics.com"]["path"] is None
    assert stored["google-analytics.com"]["purpose"] is None
    assert stored["google-analytics.com"]["known_provider"] == "Google Analytics"
    assert stored["example.com"]["known_provider"] is None

    storage = unit_client.get(f"/api/v1/scans/{scan_id}/storage", headers=headers).json()
    assert storage["total"] == 1
    assert storage["items"][0]["key_name"] == "theme"

    network = unit_client.get(f"/api/v1/scans/{scan_id}/network", headers=headers).json()
    hosts = {item["destination_domain"] for item in network["items"]}
    assert "www.google-analytics.com" in hosts
    assert "example.com" in hosts
    assert "cdn.example" in hosts
    serialized_network = str(network)
    assert "QUERYSECRET" not in serialized_network
    assert "token=REDACTED" in serialized_network
    assert "utm_source=newsletter" in serialized_network
    resources = unit_client.get(f"/api/v1/scans/{scan_id}/resources", headers=headers).json()
    resource_hosts = {item["destination_domain"] for item in resources["items"]}
    assert "cdnjs.cloudflare.com" in resource_hosts
    assert "www.google-analytics.com" in resource_hosts

    assessments = unit_client.get(
        f"/api/v1/scans/{scan_id}/assessments?page_size=50", headers=headers
    ).json()
    by_host = {item["normalized_hostname"]: item for item in assessments["items"]}
    assert by_host["www.google-analytics.com"]["classification_status"] == "known_tracker"
    assert by_host["www.google-analytics.com"]["evidence_type"] == "INFERRED"
    assert by_host["example.com"]["classification_status"] == "unknown"
    assert by_host["example.com"]["evidence_type"] == "UNKNOWN"
    assert by_host["cdnjs.cloudflare.com"]["classification_status"] == "known_provider"
    assert all(item["personal_data_transmission"] == "not_determined" for item in assessments["items"])

    evidence = unit_client.get(f"/api/v1/scans/{scan_id}/evidence?page_size=50", headers=headers).json()
    types = {item["evidence_type"] for item in evidence["items"]}
    assert {"OBSERVED", "INFERRED", "UNKNOWN"} <= types
    observed = [item for item in evidence["items"] if item["evidence_type"] == "OBSERVED"]
    assert all(item["source"] == OBSERVATION_SOURCE for item in observed)
    titles = [item["title"] for item in evidence["items"]]
    assert "Tracker assessment not completed" in titles
    assert all("cookie:" not in title for title in titles)

    history = unit_client.get("/api/v1/scans", headers=headers).json()
    assert history["total"] == 2
    assert history["items"][0]["website_domain"] == "example.com"
    overview = unit_client.get("/api/v1/dashboard/overview", headers=headers).json()
    assert overview["total_scans"] == 2
    assert overview["total_websites"] == 1
    assert overview["evidence_by_type"]["OBSERVED"] > 0
    assert overview["evidence_by_type"]["INFERRED"] > 0
    assert overview["recent_scans"][0]["website_domain"] == "example.com"


def test_failed_partial_and_isolated_scans_keep_collected_rows(unit_client):
    owner = _register(unit_client, "scan-fail@example.com")
    other = _register(unit_client, "scan-other@example.com")

    async def failed(_url: str):
        return _result(
            status="FAILED",
            error_code="scan_timeout",
            error_message="timed out token=SUPERSECRET",
            collection=_collection(cookies=[_cookie("example.com", name="sid")]),
        )

    unit_client.app.state.website_scan_runner = failed
    failed_response = unit_client.post("/api/v1/scans", json={"url": "https://example.com/slow"}, headers=owner)
    failed_body = failed_response.json()
    assert failed_body["status"] == "FAILED"
    assert "SUPERSECRET" not in failed_response.text
    assert unit_client.get(f"/api/v1/scans/{failed_body['id']}/cookies", headers=owner).json()["total"] == 1

    async def partial(_url: str):
        return _result(
            collection=_collection(
                cookies=[_cookie("example.com", name="sid")],
                collector_errors=[
                    CollectorFailureRecord(
                        collector="storage",
                        operation="read",
                        error_type="Error",
                        message="storage unavailable",
                    )
                ],
            )
        )

    unit_client.app.state.website_scan_runner = partial
    partial_body = unit_client.post(
        "/api/v1/scans", json={"url": "https://example.com/partial"}, headers=owner
    ).json()
    assert partial_body["status"] == "PARTIALLY_COMPLETED"
    assert partial_body["summary_metrics"]["collector_error_count"] == 1

    async def no_assessment(_url: str):
        result = _result(collection=_collection(network=[_request("example.com")]))
        result.tracker_intelligence = None
        return result

    unit_client.app.state.website_scan_runner = no_assessment
    missing = unit_client.post(
        "/api/v1/scans", json={"url": "https://example.com/no-assessment"}, headers=owner
    ).json()
    assert missing["status"] == "PARTIALLY_COMPLETED"
    assert missing["summary_metrics"]["tracker_assessment_status"] == "not_completed"

    assert unit_client.get(f"/api/v1/scans/{failed_body['id']}", headers=other).status_code == 404
    assert unit_client.get(f"/api/v1/scans/{failed_body['id']}/cookies", headers=other).status_code == 404
    websites = unit_client.get("/api/v1/websites", headers=owner).json()
    website_id = websites["items"][0]["id"]
    assert unit_client.get(f"/api/v1/websites/{website_id}", headers=other).status_code == 404
    assert (
        unit_client.get(
            "/api/v1/scans/00000000-0000-0000-0000-000000000099",
            headers=owner,
        ).status_code
        == 404
    )
    assert unit_client.get("/api/v1/scans", headers=other).json()["total"] == 0
    assert unit_client.get("/api/v1/dashboard/overview", headers=other).json()["total_scans"] == 0
    assert unit_client.post("/api/v1/auth/logout", json={}, headers=owner).status_code == 204
    assert unit_client.get("/api/v1/scans", headers=owner).status_code == 401


def test_scanner_exception_and_repeat_persistence_do_not_duplicate_or_leak(unit_client):
    headers = _register(unit_client, "scan-explode@example.com")

    async def explode(_url: str):
        raise RuntimeError("browser blew up with token=EXPLODESECRET")

    unit_client.app.state.website_scan_runner = explode
    response = unit_client.post("/api/v1/scans", json={"url": "https://example.com"}, headers=headers)
    assert response.status_code == 201
    assert response.json()["status"] == "FAILED"
    assert "EXPLODESECRET" not in response.text

    store = unit_client.app.state.test_store
    repo = FakeArtifactRepository(store)
    scan_id = next(iter(store.scans.values())).id
    website_id = next(iter(store.websites.values())).id
    user_id = next(iter(store.users.values())).id
    row = {
        "name": "sid",
        "domain": "example.com",
        "path": "/",
        "expires_at": None,
        "is_secure": True,
        "is_http_only": None,
        "same_site": None,
        "party_type": "first_party",
        "persistence_type": "session",
        "known_provider": None,
        "purpose": None,
        "classification_basis": None,
        "tracker_domain": None,
    }
    repo.replace_scan_results(
        user_id=user_id, scan_id=scan_id, website_id=website_id, cookies=[row, row], storage=[], network=[], evidence=[]
    )
    repo.replace_scan_results(
        user_id=user_id, scan_id=scan_id, website_id=website_id, cookies=[row], storage=[], network=[], evidence=[]
    )
    assert len([item for item in store.cookies.values() if item.scan_id == scan_id]) == 1


def test_assessment_exception_does_not_log_the_exception_text(monkeypatch, caplog):
    import logging

    from app.intelligence.trackers.engine import TrackerIntelligenceEngine
    from app.scanner.base import ControlledWebsiteScanner

    def explode(self, collection):
        raise RuntimeError("assessment token=ASSESSSECRET")

    monkeypatch.setattr(TrackerIntelligenceEngine, "assess", explode)
    scanner = ControlledWebsiteScanner(enable_collection=False)
    caplog.set_level(logging.WARNING)
    assert scanner._assess_collection(_collection(network=[_request("example.com")])) is None
    assert "ASSESSSECRET" not in caplog.text
