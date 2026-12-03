"""Owner isolation and upload rejection for the APK analysis API."""

import io

from app.apk.models import ApkContainerLimits
from tests.helpers.synthetic_axml import (
    Attr,
    Node,
    compile_manifest,
    full_manifest_tree,
    manifest_archive,
    zip_archive,
)
from tests.helpers.synthetic_dex import build_dex


def _register(client, email: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "SecurePass123", "full_name": "APK Tester"},
    )
    assert response.status_code == 201, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _apk() -> bytes:
    tree = full_manifest_tree()
    tree.children.insert(
        0,
        Node("uses-permission", [Attr("name", "string", "com.example.UNKNOWN_PERMISSION")]),
    )
    dex = build_dex(
        [
            "Lcom/google/android/gms/ads/MobileAds;",
            "Lcom/example/privacylens/MainActivity;",
        ]
    )
    return manifest_archive(compile_manifest(tree), [("classes.dex", dex)])


def _upload(client, headers, payload: bytes, name: str = "ignored.apk"):
    return client.post(
        "/api/v1/mobile/apk-analyses",
        headers=headers,
        files={"file": (name, io.BytesIO(payload), "application/octet-stream")},
    )


def test_unauthenticated_upload_is_rejected(unit_client) -> None:
    response = _upload(unit_client, {}, b"not-an-apk")
    assert response.status_code == 401


def test_authenticated_upload_history_detail_and_scan_isolation(unit_client, tmp_path) -> None:
    unit_client.app.state.apk_temp_dir = str(tmp_path)
    owner = _register(unit_client, "apk-owner@example.com")
    other = _register(unit_client, "apk-other@example.com")
    created = _upload(unit_client, owner, _apk(), name="..\\secret.apk")
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["status"] == "COMPLETED"
    assert body["package_name"] == "com.example.privacylens"
    assert body["application_name"] == "Privacy Lens"
    assert body["version_name"] == "1.2.3"
    assert body["permission_count"] == 4
    assert body["sdk_match_count"] == 1
    assert body["coverage"] == "complete"
    assert "sha256" in body
    assert "privacylens-apk" not in created.text
    assert "Traceback" not in created.text
    analysis_id = body["id"]

    detail = unit_client.get(f"/api/v1/mobile/apk-analyses/{analysis_id}", headers=owner)
    assert detail.status_code == 200
    assert detail.json()["package_name"] == "com.example.privacylens"
    assert detail.json()["limitations"]["vendor_receipt"] == "not_established"
    assert detail.json()["dex_status"] == "completed"

    permissions = unit_client.get(f"/api/v1/mobile/apk-analyses/{analysis_id}/permissions", headers=owner)
    assert permissions.status_code == 200
    names = [item["permission_name"] for item in permissions.json()["items"]]
    assert "com.example.UNKNOWN_PERMISSION" in names
    assert any(item["catalog_status"] == "unknown" for item in permissions.json()["items"])

    sdks = unit_client.get(f"/api/v1/mobile/apk-analyses/{analysis_id}/sdks", headers=owner)
    assert sdks.status_code == 200
    assert sdks.json()["items"][0]["sdk_id"] == "google_mobile_ads"
    assert sdks.json()["items"][0]["supporting_classes"]

    evidence = unit_client.get(f"/api/v1/mobile/apk-analyses/{analysis_id}/evidence", headers=owner)
    assert evidence.status_code == 200
    evidence_again = unit_client.get(f"/api/v1/mobile/apk-analyses/{analysis_id}/evidence", headers=owner)
    assert len(evidence_again.json()["items"]) == len(evidence.json()["items"])
    assert any(item["evidence_type"] == "UNKNOWN" for item in evidence.json()["items"])
    assert any(item["evidence_type"] == "DECLARED" for item in evidence.json()["items"])
    assert any(item["evidence_type"] == "INFERRED" for item in evidence.json()["items"])
    assert any(item["evidence_type"] == "OBSERVED" for item in evidence.json()["items"])

    for suffix in ("", "/permissions", "/sdks", "/evidence"):
        hidden = unit_client.get(f"/api/v1/mobile/apk-analyses/{analysis_id}{suffix}", headers=other)
        assert hidden.status_code == 404
        assert hidden.json()["error"]["code"] == "not_found"
        assert body["package_name"] not in hidden.text
        assert body["sha256"] not in hidden.text

    scans = unit_client.get("/api/v1/scans", headers=owner)
    assert scans.status_code == 200
    assert scans.json()["items"] == []
    websites = unit_client.get("/api/v1/websites", headers=owner)
    assert websites.status_code == 200
    assert list(tmp_path.glob("privacylens-apk-*")) == []


def test_history_pagination_returns_newest_first(unit_client) -> None:
    owner = _register(unit_client, "apk-pages@example.com")
    payload = _apk()
    first = _upload(unit_client, owner, payload)
    second = _upload(unit_client, owner, payload)
    assert first.status_code == 201
    assert second.status_code == 201
    page = unit_client.get("/api/v1/mobile/apk-analyses?page=1&page_size=1", headers=owner)
    assert page.status_code == 200
    assert page.json()["total"] == 2
    assert page.json()["items"][0]["id"] == second.json()["id"]
    assert page.json()["items"][0]["package_name"] == "com.example.privacylens"
    older = unit_client.get("/api/v1/mobile/apk-analyses?page=2&page_size=1", headers=owner)
    assert older.json()["items"][0]["id"] == first.json()["id"]


def test_api_rejects_oversized_invalid_and_manifestless_uploads(unit_client, tmp_path) -> None:
    unit_client.app.state.apk_temp_dir = str(tmp_path)
    unit_client.app.state.apk_container_limits = ApkContainerLimits(max_apk_bytes=32)
    owner = _register(unit_client, "apk-reject@example.com")
    oversized = _upload(unit_client, owner, b"x" * 64)
    assert oversized.status_code == 413
    assert oversized.json()["error"]["code"] == "payload_too_large"
    assert "Traceback" not in oversized.text

    unit_client.app.state.apk_container_limits = None
    invalid = _upload(unit_client, owner, b"this is not a zip")
    assert invalid.status_code == 400
    assert "privacylens-apk" not in invalid.text
    missing = _upload(unit_client, owner, zip_archive([("classes.dex", b"no-manifest")]))
    assert missing.status_code == 400
    history = unit_client.get("/api/v1/mobile/apk-analyses", headers=owner)
    assert history.json()["total"] == 0
    assert list(tmp_path.glob("privacylens-apk-*")) == []
