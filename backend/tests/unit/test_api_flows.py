"""API contract and service behavior tests covering auth, consents, evidence, isolation, and dashboard."""

from datetime import datetime, timezone
import uuid


def _register_and_headers(client, email: str, password: str = "SecurePass123", full_name: str = "Test User"):
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    assert res.status_code == 201, res.text
    body = res.json()
    return body, {"Authorization": f"Bearer {body['access_token']}"}


def test_system_and_health_endpoints(unit_client):
    root_health = unit_client.get("/health")
    assert root_health.status_code == 200
    assert "database" in root_health.json()

    v1_health = unit_client.get("/api/v1/health")
    assert v1_health.status_code == 200

    info = unit_client.get("/api/v1/system/info")
    assert info.status_code == 200
    data = info.json()
    assert data["app_name"] == "PRIVACYLENS"
    assert "jwt_secret_key" not in data


def test_registration_duplicate_login_logout_and_auth_guard(unit_client):
    # Unauthenticated access rejected
    assert unit_client.get("/api/v1/auth/me").status_code == 401
    assert unit_client.get("/api/v1/dashboard/overview").status_code == 401

    reg_body, headers = _register_and_headers(unit_client, "alice@example.com", full_name="Alice")
    assert reg_body["user"]["email"] == "alice@example.com"

    # Duplicate email rejected with 409
    dup = unit_client.post(
        "/api/v1/auth/register",
        json={"email": "ALICE@example.com", "password": "SecurePass123", "full_name": "Alice 2"},
    )
    assert dup.status_code == 409

    # Invalid login rejected
    bad_login = unit_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword99"},
    )
    assert bad_login.status_code == 401

    # Valid login works
    good_login = unit_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "SecurePass123"},
    )
    assert good_login.status_code == 200
    login_tokens = good_login.json()
    login_headers = {"Authorization": f"Bearer {login_tokens['access_token']}"}

    assert unit_client.get("/api/v1/auth/me", headers=login_headers).status_code == 200

    # Logout revokes the active token
    logout_res = unit_client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": login_tokens["refresh_token"]},
        headers=login_headers,
    )
    assert logout_res.status_code == 204
    assert unit_client.get("/api/v1/auth/me", headers=login_headers).status_code == 401

    # Revoked refresh token cannot be reused
    refresh_res = unit_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": login_tokens["refresh_token"]},
    )
    assert refresh_res.status_code == 401


def test_consent_defaults_and_updates_with_history(unit_client):
    _, headers = _register_and_headers(unit_client, "consents@example.com")

    initial = unit_client.get("/api/v1/auth/consents", headers=headers)
    assert initial.status_code == 200
    items = initial.json()
    assert len(items) == 4
    assert all(item["granted"] is False for item in items)

    updated = unit_client.put(
        "/api/v1/auth/consents/EXTERNAL_AI_PROCESSING",
        json={"granted": True, "policy_version": "1.1"},
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["granted"] is True

    history = unit_client.get("/api/v1/auth/consents/history", headers=headers)
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["category"] == "EXTERNAL_AI_PROCESSING"


def test_evidence_crud_filtering_user_isolation_and_dashboard(unit_client):
    _, alice_headers = _register_and_headers(unit_client, "alice.iso@example.com")
    _, bob_headers = _register_and_headers(unit_client, "bob.iso@example.com")

    # Alice registers a website
    site_res = unit_client.post(
        "/api/v1/websites",
        json={"url": "https://example.org/privacy", "title": "Example Org"},
        headers=alice_headers,
    )
    assert site_res.status_code == 201
    website_id = site_res.json()["id"]

    # Bob cannot read Alice's website or attach evidence to it
    assert unit_client.get(f"/api/v1/websites/{website_id}", headers=bob_headers).status_code == 404

    now = datetime.now(timezone.utc).isoformat()
    bob_forged = unit_client.post(
        "/api/v1/evidence",
        json={
            "target_type": "WEBSITE",
            "target_id": website_id,
            "platform": "WEB",
            "evidence_category": "cookie",
            "evidence_type": "OBSERVED",
            "title": "Forged attachment",
            "description": "Attempt to attach to another user's target.",
            "observed_value": None,
            "normalized_value": "_ga",
            "source": "test",
            "source_reference": "https://example.org",
            "detection_method": "browser_cookie_jar",
            "confidence": 1.0,
            "observed_at": now,
        },
        headers=bob_headers,
    )
    assert bob_forged.status_code == 404

    # Alice creates two evidence records of different types
    ev1 = unit_client.post(
        "/api/v1/evidence",
        json={
            "target_type": "WEBSITE",
            "target_id": website_id,
            "platform": "WEB",
            "evidence_category": "cookie",
            "evidence_type": "OBSERVED",
            "title": "Session cookie observed",
            "description": "First-party session cookie observed.",
            "observed_value": {"name": "sid"},
            "normalized_value": "sid",
            "source": "manual_entry",
            "source_reference": "https://example.org",
            "detection_method": "cookie_jar",
            "confidence": 1.0,
            "observed_at": now,
        },
        headers=alice_headers,
    )
    assert ev1.status_code == 201
    ev1_id = ev1.json()["id"]

    ev2 = unit_client.post(
        "/api/v1/evidence",
        json={
            "target_type": "WEBSITE",
            "target_id": website_id,
            "platform": "WEB",
            "evidence_category": "policy_disclosure",
            "evidence_type": "DECLARED",
            "title": "Analytics disclosure",
            "description": "Policy states usage analytics are collected.",
            "observed_value": {"quote": "We collect usage analytics."},
            "normalized_value": "usage_analytics",
            "source": "policy_reader",
            "source_reference": "https://example.org/privacy#p2",
            "detection_method": "manual_clause_review",
            "confidence": 0.95,
            "observed_at": now,
        },
        headers=alice_headers,
    )
    assert ev2.status_code == 201

    # Bob cannot fetch Alice's evidence by ID
    assert unit_client.get(f"/api/v1/evidence/{ev1_id}", headers=bob_headers).status_code == 404

    # Filtering works
    filtered = unit_client.get(
        "/api/v1/evidence?evidence_type=DECLARED&evidence_category=policy_disclosure",
        headers=alice_headers,
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["evidence_type"] == "DECLARED"

    # Dashboard overview reflects exact real counts
    alice_dash = unit_client.get("/api/v1/dashboard/overview", headers=alice_headers).json()
    assert alice_dash["total_websites"] == 1
    assert alice_dash["total_evidence_records"] == 2
    assert alice_dash["evidence_by_type"]["OBSERVED"] == 1
    assert alice_dash["evidence_by_type"]["DECLARED"] == 1

    bob_dash = unit_client.get("/api/v1/dashboard/overview", headers=bob_headers).json()
    assert bob_dash["total_websites"] == 0
    assert bob_dash["total_evidence_records"] == 0
    assert uuid.UUID(ev1_id)
