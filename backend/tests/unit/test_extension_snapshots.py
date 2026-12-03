"""Consent-gated extension snapshot API.

These tests use the in-memory repository fakes from unit_client. They do not
open PostgreSQL and they do not launch a browser. Live database coverage is in
tests/integration/test_postgres_integration.py.
"""

import logging
import socket
import uuid
from datetime import datetime, timedelta, timezone

from app.scanner.base import ControlledWebsiteScanner
from app.scanner.browser_manager import PlaywrightBrowserManager, _default_playwright_factory
from app.scanner.url_security import URLSecurityValidator

SECRET = "SUPERSECRET"
FRAGMENT_SECRET = "fragmentsecret"


def _register(client, email: str):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "SecurePass123", "full_name": "Snapshot User"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return body, {"Authorization": f"Bearer {body['access_token']}"}


def _grant(client, headers, granted: bool = True):
    response = client.put(
        "/api/v1/auth/consents/BROWSER_DATA_SYNC",
        json={"granted": granted, "policy_version": "1.0"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response


def _payload(**overrides):
    body = {
        "client_snapshot_id": str(uuid.uuid4()),
        "page_url": "https://snapshot.example/home",
        "page_title": "Example",
        "inspected_at": "2026-12-03T10:15:00+00:00",
        "resource_urls": [
            "https://snapshot.example/app.js",
            "https://cdn.snapshot.example/lib.js",
        ],
    }
    body.update(overrides)
    return body


def _store(client):
    return client.app.state.test_store


def _dump(client) -> str:
    store = _store(client)
    return "\n".join(
        repr(bucket)
        for bucket in (
            store.extension_snapshots,
            store.extension_snapshot_resources,
            store.evidence,
            store.websites,
            store.scans,
            store.cookies,
            store.network_observations,
            store.storage_records,
        )
    )


def _assert_no_snapshot_writes(client):
    store = _store(client)
    assert store.extension_snapshots == {}
    assert store.extension_snapshot_resources == {}
    assert store.evidence == {}
    assert store.websites == {}
    assert store.scans == {}
    assert store.cookies == {}
    assert store.network_observations == {}
    assert store.storage_records == {}


def test_authenticated_submission_stores_observed_metadata(unit_client):
    _, headers = _register(unit_client, "snapshot-ok@example.com")
    _grant(unit_client, headers)
    created = unit_client.post("/api/v1/extension/snapshots", json=_payload(), headers=headers)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["status"] == "accepted"
    assert body["page_origin"] == "https://snapshot.example"
    assert body["inspected_at"].startswith("2026-12-03T10:15:00")
    assert body["counts"] == {
        "first_party_resources": 1,
        "third_party_resources": 1,
        "omitted_resources": 0,
        "duplicate_resources": 0,
        "third_party_origins": 1,
    }

    detail = unit_client.get(f"/api/v1/extension/snapshots/{body['snapshot_id']}", headers=headers)
    assert detail.status_code == 200, detail.text
    resources = detail.json()["resources"]
    assert [item["party"] for item in resources] == ["first_party", "third_party"]
    assert resources[1]["origin"] == "https://cdn.snapshot.example"

    store = _store(unit_client)
    assert len(store.websites) == 1
    assert len(store.extension_snapshots) == 1
    assert store.scans == {}
    assert store.cookies == {}
    assert store.network_observations == {}
    evidence = list(store.evidence.values())
    assert evidence
    assert {item.evidence_type for item in evidence} == {"OBSERVED"}
    assert {item.platform for item in evidence} == {"BROWSER"}
    assert {item.detection_method for item in evidence} == {"browser_resource_timing"}
    assert {item.source for item in evidence} == {"privacylens_browser_extension"}
    assert all(item.scan_id is None for item in evidence)
    assert all("does not prove" in item.description for item in evidence)
    assert all(item.additional_metadata["tracker_assessment"] == "not_performed" for item in evidence)
    assert all(
        item.additional_metadata["personal_data_transmission"] == "not_determined" for item in evidence
    )
    assert all("known_tracker" not in item.additional_metadata for item in evidence)

    summary = unit_client.get("/api/v1/evidence/summary", headers=headers).json()
    assert summary["by_evidence_type"] == {"OBSERVED": len(evidence)}
    assert "INFERRED" not in summary["by_evidence_type"]
    overview = unit_client.get("/api/v1/dashboard/overview", headers=headers).json()
    assert overview["total_scans"] == 0
    assert overview["total_websites"] == 1
    assert unit_client.get("/api/v1/scans", headers=headers).json()["total"] == 0

    empty = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(resource_urls=[]),
        headers=headers,
    )
    assert empty.status_code == 201, empty.text
    assert empty.json()["counts"]["first_party_resources"] == 0
    assert empty.json()["counts"]["third_party_resources"] == 0
    assert empty.json()["website_id"] == body["website_id"]


def test_missing_denied_and_revoked_consent_write_nothing(unit_client):
    _, missing_headers = _register(unit_client, "snapshot-missing@example.com")
    missing = unit_client.post(
        "/api/v1/extension/snapshots", json=_payload(), headers=missing_headers
    )
    assert missing.status_code == 403
    assert "BROWSER_DATA_SYNC" in missing.json()["error"]["message"]
    assert "consent_granted" not in missing.text
    _assert_no_snapshot_writes(unit_client)

    _, denied_headers = _register(unit_client, "snapshot-denied@example.com")
    _grant(unit_client, denied_headers, granted=False)
    denied = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(page_url="chrome://newtab"),
        headers=denied_headers,
    )
    assert denied.status_code == 403
    assert "chrome://" not in denied.text
    assert _store(unit_client).extension_snapshots == {}
    assert _store(unit_client).websites == {}

    _, revoked_headers = _register(unit_client, "snapshot-revoked@example.com")
    _grant(unit_client, revoked_headers, granted=True)
    _grant(unit_client, revoked_headers, granted=False)
    revoked = unit_client.post(
        "/api/v1/extension/snapshots", json=_payload(), headers=revoked_headers
    )
    assert revoked.status_code == 403
    assert _store(unit_client).extension_snapshots == {}
    consents = [
        row
        for row in _store(unit_client).consents.values()
        if row.category == "BROWSER_DATA_SYNC" and row.granted
    ]
    assert consents == []


def test_revoked_consent_blocks_new_snapshots_and_keeps_the_stored_one(unit_client):
    _, headers = _register(unit_client, "snapshot-keep@example.com")
    _grant(unit_client, headers)
    created = unit_client.post("/api/v1/extension/snapshots", json=_payload(), headers=headers)
    assert created.status_code == 201
    snapshot_id = created.json()["snapshot_id"]

    _grant(unit_client, headers, granted=False)
    again = unit_client.post("/api/v1/extension/snapshots", json=_payload(), headers=headers)
    assert again.status_code == 403
    assert len(_store(unit_client).extension_snapshots) == 1
    assert unit_client.get(f"/api/v1/extension/snapshots/{snapshot_id}", headers=headers).status_code == 200


def test_client_consent_flag_and_identity_fields_are_rejected(unit_client):
    _, headers = _register(unit_client, "snapshot-flag@example.com")
    forged = unit_client.post(
        "/api/v1/extension/snapshots",
        json={**_payload(), "consent_granted": True, "user_id": str(uuid.uuid4())},
        headers=headers,
    )
    assert forged.status_code == 422
    _assert_no_snapshot_writes(unit_client)

    _grant(unit_client, headers)
    still_forged = unit_client.post(
        "/api/v1/extension/snapshots",
        json={
            **_payload(),
            "evidence_type": "INFERRED",
            "cookie": "session=secret",
            "headers": {"authorization": "Bearer secret"},
        },
        headers=headers,
    )
    assert still_forged.status_code == 422
    _assert_no_snapshot_writes(unit_client)


def test_unauthenticated_submission_writes_nothing(unit_client):
    missing = unit_client.post("/api/v1/extension/snapshots", json=_payload())
    assert missing.status_code == 401
    garbage = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(),
        headers={"Authorization": "Bearer not-a-token"},
    )
    assert garbage.status_code == 401
    assert unit_client.get(f"/api/v1/extension/snapshots/{uuid.uuid4()}").status_code == 401
    _assert_no_snapshot_writes(unit_client)


def test_invalid_and_unsupported_page_urls_are_rejected(unit_client):
    _, headers = _register(unit_client, "snapshot-urls@example.com")
    _grant(unit_client, headers)
    rejected = [
        "chrome://newtab",
        "chrome-extension://abcdefghijklmnop/page.html",
        "file:///C:/secret.txt",
        "javascript:alert(1)",
        "data:text/html,secret",
        "ftp://example.com/file",
        "about:blank",
        "http://user:S3cretPass@example.com/path",
        "https://",
        "not a url",
        "http://example.com/a b",
    ]
    for page_url in rejected:
        response = unit_client.post(
            "/api/v1/extension/snapshots",
            json=_payload(page_url=page_url),
            headers=headers,
        )
        assert response.status_code == 422, page_url
        assert "S3cretPass" not in response.text
        assert "C:/secret" not in response.text
        assert page_url not in response.text
    _assert_no_snapshot_writes(unit_client)

    future = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            inspected_at=(datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
        ),
        headers=headers,
    )
    assert future.status_code == 422
    assert "24 hours" in future.json()["error"]["message"]
    naive = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(inspected_at="2026-12-03T10:15:00"),
        headers=headers,
    )
    assert naive.status_code == 422
    _assert_no_snapshot_writes(unit_client)


def test_sensitive_query_and_fragment_are_redacted(unit_client, caplog):
    _, headers = _register(unit_client, "snapshot-redact@example.com")
    _grant(unit_client, headers)
    caplog.set_level(logging.INFO)
    page_url = (
        f"https://snapshot.example/home?token={SECRET}&id=42#access_token={FRAGMENT_SECRET}"
    )
    created = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            page_url=page_url,
            resource_urls=[
                f"https://cdn.snapshot.example/a.js?password=hunter2&x=1#{FRAGMENT_SECRET}",
                "https://snapshot.example/app.js",
            ],
        ),
        headers=headers,
    )
    assert created.status_code == 201, created.text
    snapshot_id = created.json()["snapshot_id"]
    detail = unit_client.get(f"/api/v1/extension/snapshots/{snapshot_id}", headers=headers).json()
    assert detail["sanitized_page_url"] == "https://snapshot.example/home?token=REDACTED&id=42"
    assert SECRET not in detail["sanitized_page_url"]
    assert FRAGMENT_SECRET not in detail["sanitized_page_url"]
    stored_resource = next(
        item for item in detail["resources"] if item["origin"] == "https://cdn.snapshot.example"
    )
    assert stored_resource["sanitized_url"] == "https://cdn.snapshot.example/a.js?password=REDACTED&x=1"
    assert "hunter2" not in _dump(unit_client)
    assert SECRET not in _dump(unit_client)
    assert FRAGMENT_SECRET not in _dump(unit_client)
    logged = " ".join(
        f"{record.getMessage()} {getattr(record, 'extra_data', '')}" for record in caplog.records
    )
    assert SECRET not in logged
    assert "hunter2" not in logged
    assert FRAGMENT_SECRET not in logged


def test_oversized_body_and_resource_limits(unit_client):
    _, headers = _register(unit_client, "snapshot-limits@example.com")
    _grant(unit_client, headers)
    huge = b'{"page_url":"' + (b"a" * (800 * 1024)) + b'"}'
    oversized = unit_client.post(
        "/api/v1/extension/snapshots",
        content=huge,
        headers={**headers, "Content-Type": "application/json"},
    )
    assert oversized.status_code == 422
    assert oversized.json()["error"]["message"] == "The snapshot body is too large."

    too_many = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            resource_urls=[f"https://cdn.snapshot.example/{index}.js" for index in range(301)]
        ),
        headers=headers,
    )
    assert too_many.status_code == 422
    long_resource = "https://cdn.snapshot.example/" + ("a" * 4097)
    too_long = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(resource_urls=[long_resource]),
        headers=headers,
    )
    assert too_long.status_code == 422
    _assert_no_snapshot_writes(unit_client)

    accepted = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            resource_urls=[f"https://cdn.snapshot.example/{index}.js" for index in range(300)]
        ),
        headers=headers,
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["counts"]["third_party_resources"] == 300
    assert accepted.json()["counts"]["third_party_origins"] == 1


def test_duplicate_resources_collapse_and_unsupported_resources_are_omitted(unit_client):
    _, headers = _register(unit_client, "snapshot-dupes@example.com")
    _grant(unit_client, headers)
    created = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            resource_urls=[
                "https://cdn.snapshot.example/lib.js",
                "https://cdn.snapshot.example/lib.js",
                "https://cdn.snapshot.example/lib.js#one",
                "https://cdn.snapshot.example/lib.js#two",
                "https://cdn.snapshot.example/lib.js?token=AAA",
                "https://cdn.snapshot.example/lib.js?token=BBB",
                "https://snapshot.example/app.js",
                "chrome://extensions",
            ]
        ),
        headers=headers,
    )
    assert created.status_code == 201, created.text
    counts = created.json()["counts"]
    assert counts["duplicate_resources"] == 4
    assert counts["omitted_resources"] == 1
    assert counts["first_party_resources"] == 1
    assert counts["third_party_resources"] == 2
    assert "AAA" not in _dump(unit_client)
    assert "BBB" not in _dump(unit_client)
    assert len(_store(unit_client).extension_snapshot_resources) == 3


def test_origin_rules_and_website_reuse(unit_client):
    _, headers = _register(unit_client, "snapshot-origin@example.com")
    _grant(unit_client, headers)
    first = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            page_url="http://127.0.0.1:8765/local-page.html",
            resource_urls=[
                "http://127.0.0.1:8765/first-party.js",
                "http://127.0.0.1:8766/third-party.js",
                "https://127.0.0.1:8765/other-scheme.js",
                "http://www.127.0.0.1/not-used.js",
            ],
        ),
        headers=headers,
    )
    assert first.status_code == 201, first.text
    assert first.json()["page_origin"] == "http://127.0.0.1:8765"
    detail = unit_client.get(
        f"/api/v1/extension/snapshots/{first.json()['snapshot_id']}", headers=headers
    ).json()
    parties = {item["sanitized_url"]: item["party"] for item in detail["resources"]}
    assert parties["http://127.0.0.1:8765/first-party.js"] == "first_party"
    assert parties["http://127.0.0.1:8766/third-party.js"] == "third_party"
    assert parties["https://127.0.0.1:8765/other-scheme.js"] == "third_party"

    second = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            page_url="http://127.0.0.1:8765/other-path",
            resource_urls=["https://www.snapshot.example/widget.js"],
        ),
        headers=headers,
    )
    assert second.status_code == 201
    assert second.json()["website_id"] == first.json()["website_id"]
    assert len(_store(unit_client).websites) == 1
    www = unit_client.get(
        f"/api/v1/extension/snapshots/{second.json()['snapshot_id']}", headers=headers
    ).json()["resources"][0]
    assert www["origin"] == "https://www.snapshot.example"
    assert www["party"] == "third_party"


def test_replay_does_not_store_a_second_copy(unit_client):
    _, headers = _register(unit_client, "snapshot-replay@example.com")
    _grant(unit_client, headers)
    payload = _payload()
    first = unit_client.post("/api/v1/extension/snapshots", json=payload, headers=headers)
    assert first.status_code == 201
    evidence_count = len(_store(unit_client).evidence)
    replay = unit_client.post(
        "/api/v1/extension/snapshots",
        json={**payload, "page_url": f"https://snapshot.example/home?token={SECRET}"},
        headers=headers,
    )
    assert replay.status_code == 200, replay.text
    assert replay.json()["status"] == "already_stored"
    assert replay.json()["snapshot_id"] == first.json()["snapshot_id"]
    assert replay.json()["inspected_at"] == first.json()["inspected_at"]
    assert len(_store(unit_client).extension_snapshots) == 1
    assert len(_store(unit_client).evidence) == evidence_count
    assert SECRET not in _dump(unit_client)


def test_users_cannot_read_each_others_snapshots(unit_client):
    _, alice_headers = _register(unit_client, "snapshot-alice@example.com")
    _, bob_headers = _register(unit_client, "snapshot-bob@example.com")
    _grant(unit_client, alice_headers)
    _grant(unit_client, bob_headers)
    payload = _payload(page_url=f"https://snapshot.example/home?token={SECRET}&id=7")
    alice = unit_client.post("/api/v1/extension/snapshots", json=payload, headers=alice_headers)
    assert alice.status_code == 201, alice.text
    snapshot_id = alice.json()["snapshot_id"]

    assert unit_client.get(
        f"/api/v1/extension/snapshots/{snapshot_id}", headers=bob_headers
    ).status_code == 404
    assert unit_client.get("/api/v1/evidence/summary", headers=bob_headers).json()["total"] == 0
    assert unit_client.get("/api/v1/websites", headers=bob_headers).json()["total"] == 0
    assert SECRET not in unit_client.get(
        f"/api/v1/extension/snapshots/{snapshot_id}", headers=alice_headers
    ).text

    bob = unit_client.post("/api/v1/extension/snapshots", json=payload, headers=bob_headers)
    assert bob.status_code == 201, bob.text
    assert bob.json()["snapshot_id"] != snapshot_id
    assert unit_client.get(
        f"/api/v1/extension/snapshots/{bob.json()['snapshot_id']}", headers=alice_headers
    ).status_code == 404


def test_submission_does_not_fetch_or_launch_a_browser(unit_client, monkeypatch):
    calls = []
    real_getaddrinfo = socket.getaddrinfo

    def guarded_getaddrinfo(host, port, *args, **kwargs):
        calls.append(str(host))
        if str(host) in {"127.0.0.1", "snapshot.example", "cdn.snapshot.example"}:
            raise AssertionError(f"DNS lookup for submitted host {host}")
        return real_getaddrinfo(host, port, *args, **kwargs)

    def fail_validation(*_args, **_kwargs):
        raise AssertionError("URLSecurityValidator was called")

    def fail_scan(*_args, **_kwargs):
        raise AssertionError("A server-side browser scan was started")

    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(URLSecurityValidator, "validate_url", fail_validation)
    monkeypatch.setattr(URLSecurityValidator, "resolve_and_validate_host", fail_validation)
    monkeypatch.setattr(ControlledWebsiteScanner, "inspect_url", fail_scan)
    monkeypatch.setattr(PlaywrightBrowserManager, "start", fail_scan)
    monkeypatch.setattr(
        "app.scanner.browser_manager._default_playwright_factory",
        lambda: fail_scan(),
    )

    _, headers = _register(unit_client, "snapshot-nofetch@example.com")
    _grant(unit_client, headers)
    created = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            page_url="http://127.0.0.1:8765/local-page.html?token=SUPERSECRET",
            resource_urls=["http://127.0.0.1:8765/app.js", "https://cdn.snapshot.example/lib.js"],
        ),
        headers=headers,
    )
    assert created.status_code == 201, created.text
    assert created.json()["page_origin"] == "http://127.0.0.1:8765"
    assert calls == []
    assert _default_playwright_factory is not None
    assert _store(unit_client).scans == {}
    assert "SUPERSECRET" not in _dump(unit_client)


def test_snapshot_history_is_paginated_newest_first_and_isolated(unit_client):
    _, alice_headers = _register(unit_client, "history-alice@example.com")
    _, bob_headers = _register(unit_client, "history-bob@example.com")
    _grant(unit_client, alice_headers)
    _grant(unit_client, bob_headers)

    older = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            page_title="Older page",
            inspected_at="2026-12-03T08:00:00+00:00",
            resource_urls=["https://snapshot.example/old.js"],
        ),
        headers=alice_headers,
    )
    newer = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(
            page_url="https://other.example/home",
            page_title="Newer page",
            inspected_at="2026-12-03T12:00:00+00:00",
            resource_urls=["https://cdn.snapshot.example/new.js"],
        ),
        headers=alice_headers,
    )
    assert older.status_code == 201, older.text
    assert newer.status_code == 201, newer.text
    bob = unit_client.post(
        "/api/v1/extension/snapshots",
        json=_payload(page_title="Bob page", inspected_at="2026-12-03T13:00:00+00:00"),
        headers=bob_headers,
    )
    assert bob.status_code == 201, bob.text

    assert unit_client.get("/api/v1/extension/snapshots").status_code == 401
    assert unit_client.get("/api/v1/extension/snapshots?page=0", headers=alice_headers).status_code == 422
    assert unit_client.get(
        "/api/v1/extension/snapshots?page_size=51", headers=alice_headers
    ).status_code == 422

    first_page = unit_client.get(
        "/api/v1/extension/snapshots?page=1&page_size=1", headers=alice_headers
    )
    assert first_page.status_code == 200, first_page.text
    first_body = first_page.json()
    assert first_body["total"] == 2
    assert first_body["page"] == 1
    assert first_body["page_size"] == 1
    assert len(first_body["items"]) == 1
    assert first_body["items"][0]["snapshot_id"] == newer.json()["snapshot_id"]
    assert first_body["items"][0]["page_title"] == "Newer page"
    assert first_body["items"][0]["page_origin"] == "https://other.example"
    assert first_body["items"][0]["third_party_resources"] == 1
    assert "sanitized_url" not in first_page.text
    assert "resource_urls" not in first_page.text

    second_page = unit_client.get(
        "/api/v1/extension/snapshots?page=2&page_size=1", headers=alice_headers
    ).json()
    assert second_page["items"][0]["snapshot_id"] == older.json()["snapshot_id"]
    assert second_page["items"][0]["page_title"] == "Older page"
    assert second_page["items"][0]["first_party_resources"] == 1

    bob_history = unit_client.get("/api/v1/extension/snapshots", headers=bob_headers).json()
    assert bob_history["total"] == 1
    assert bob_history["items"][0]["snapshot_id"] == bob.json()["snapshot_id"]
    assert bob_history["items"][0]["page_title"] == "Bob page"
    assert newer.json()["snapshot_id"] not in {item["snapshot_id"] for item in bob_history["items"]}
