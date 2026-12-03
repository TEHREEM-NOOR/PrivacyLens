"""Tests for M2-T03 tracker matching, assessment, and evidence integration.

These tests do not scan public websites and do not write to the database.
"""

import asyncio
import uuid
from datetime import datetime, timezone

from app.evidence.schemas import EvidenceType, TargetType
from app.intelligence.trackers.dataset import (
    DATASET_LICENSE_NOTE,
    DATASET_UPDATED_AT,
    DATASET_VERSION,
    DEFAULT_DATASET,
    TrackerDataset,
    TrackerDatasetEntry,
)
from app.intelligence.trackers.engine import TrackerIntelligenceEngine
from app.intelligence.trackers.evidence import TrackerAssessmentEvidenceCollector
from app.intelligence.trackers.matching import DomainMatcher
from app.intelligence.trackers.models import (
    EXACT_MATCH_CONFIDENCE,
    NOT_ASSESSED_CONFIDENCE,
    SUBDOMAIN_MATCH_CONFIDENCE,
    UNKNOWN_CONFIDENCE,
)
from app.scanner.observations import (
    CookieObservation,
    ExternalResourceObservation,
    NetworkRequestObservation,
    WebsiteCollectionResult,
)
from tests.unit.test_scanner_collection import FakePlaywrightCM, _ok_scenario, _scanner

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


def _boundary_dataset() -> TrackerDataset:
    rows = (
        TrackerDatasetEntry(
            domain="tracker.com",
            provider_name="Boundary Tracker",
            category="analytics",
            classification="known_tracker",
            known_purpose="Synthetic rule used only to test hostname boundaries.",
            match_subdomains=True,
            evidence_source="https://example.com/tracker-boundary",
            source_reliability="high",
        ),
        TrackerDatasetEntry(
            domain="pixels.example",
            provider_name="Exact Pixel",
            category="advertising",
            classification="known_tracker",
            known_purpose="Synthetic exact host with subdomains disabled.",
            match_subdomains=False,
            evidence_source="https://example.com/pixel-boundary",
            source_reliability="high",
        ),
    )
    return TrackerDataset(
        version="boundary-test",
        updated_at=DATASET_UPDATED_AT,
        license_note="Synthetic dataset for matcher tests.",
        entries=rows,
    )


def _cookie(domain: str | None, *, party: str = "third_party", name: str = "_ga") -> CookieObservation:
    return CookieObservation(
        name=name,
        name_status="observed",
        domain=domain,
        domain_status="observed" if domain else "unavailable",
        path="/",
        path_status="observed",
        expires_at=None,
        secure="unknown",
        http_only="unknown",
        same_site=None,
        same_site_status="unavailable",
        persistence_type="unknown",
        party_type=party,  # type: ignore[arg-type]
        observed_at=NOW,
    )


def _request(hostname: str | None, *, party: str = "third_party") -> NetworkRequestObservation:
    return NetworkRequestObservation(
        request_url=f"https://{hostname}/hit" if hostname else None,
        hostname=hostname,
        http_method="GET",
        resource_type="script",
        initiator=None,
        initiator_status="unavailable",
        party_type=party,  # type: ignore[arg-type]
        observed_at=NOW,
    )


def _resource(
    hostname: str | None,
    *,
    party: str = "third_party",
    resource_type: str = "script",
) -> ExternalResourceObservation:
    return ExternalResourceObservation(
        resource_url=f"https://{hostname}/lib.js" if hostname else None,
        hostname=hostname,
        resource_type=resource_type,
        party_type=party,  # type: ignore[arg-type]
        observed_at=NOW,
    )


def _collection(**kwargs: object) -> WebsiteCollectionResult:
    payload = {
        "scan_id": "scan-test",
        "target_url": "https://example.com/",
        "target_hostname": "example.com",
        "cookies": [],
        "storage": [],
        "network": [],
        "external_resources": [],
        "collector_errors": [],
        "truncated": {},
        "limitations": [],
    }
    payload.update(kwargs)
    return WebsiteCollectionResult.model_validate(payload)


def test_dataset_is_small_cited_and_not_a_copied_blocklist() -> None:
    assert DEFAULT_DATASET.version == DATASET_VERSION
    assert DEFAULT_DATASET.updated_at == DATASET_UPDATED_AT
    assert "No third-party blocklist is copied" in DATASET_LICENSE_NOTE
    domains = [entry.domain for entry in DEFAULT_DATASET.entries]
    assert len(domains) == len(set(domains))
    assert 5 <= len(domains) <= 20
    for entry in DEFAULT_DATASET.entries:
        assert entry.evidence_source.startswith("https://")
        assert entry.source_reliability == "high"
        assert isinstance(entry.match_subdomains, bool)
        fields = entry.registry_fields()
        assert set(fields) == {
            "domain",
            "company",
            "category",
            "known_purpose",
            "related_domains",
            "evidence_source",
            "source_reliability",
            "last_verified_at",
        }
        assert fields["company"] == entry.provider_name


def test_matcher_rejects_substring_and_unlisted_subdomains() -> None:
    matcher = DomainMatcher(_boundary_dataset())
    assert matcher.match("tracker.com") is not None
    assert matcher.match("TRACKER.COM.") is not None
    assert matcher.match("ads.tracker.com") is not None
    assert matcher.match("ads.tracker.com").match_kind == "explicit_subdomain"  # type: ignore[union-attr]
    assert matcher.match("example-tracker.com") is None
    assert matcher.match("nottracker.com") is None
    assert matcher.match("tracker.com.evil.com") is None
    assert matcher.match("pixels.example") is not None
    assert matcher.match("pixels.example").match_kind == "exact_domain"  # type: ignore[union-attr]
    assert matcher.match("child.pixels.example") is None
    assert matcher.match("8.8.8.8") is None
    assert matcher.match("[::1]") is None
    assert matcher.match("bad host") is None
    assert matcher.match(None) is None


def test_seed_matches_known_services_and_leaves_lookalikes_unknown() -> None:
    engine = TrackerIntelligenceEngine()
    collection = _collection(
        cookies=[
            _cookie(".doubleclick.net", name="IDE"),
            _cookie(".example.com", name="_ga", party="first_party"),
        ],
        network=[
            _request("www.google-analytics.com"),
            _request("analytics.google.com"),
            _request("google.com"),
            _request("notgoogle-analytics.com"),
            _request("cdnjs.cloudflare.com"),
            _request("cdn.jsdelivr.net"),
            _request("jsdelivr.net"),
            _request("connect.facebook.net"),
            _request("www.connect.facebook.net"),
            _request("static.hotjar.com"),
            _request("example-hotjar.com"),
            _request("www.clarity.ms"),
            _request("clarity.ms"),
            _request("plausible.io"),
            _request("stats.plausible.io"),
            _request("www.googletagmanager.com"),
            _request("8.8.8.8"),
        ],
        external_resources=[_resource("cdnjs.cloudflare.com", resource_type="script")],
    )
    before = collection.cookies[1].tracker_classification
    result = engine.assess(collection)
    assert collection.cookies[1].tracker_classification == before == "not_assessed"
    by_host = {item.normalized_hostname: item for item in result.assessments if item.normalized_hostname}
    assert by_host["doubleclick.net"].classification_status == "known_tracker"
    assert by_host["doubleclick.net"].matched_category == "advertising"
    assert by_host["doubleclick.net"].confidence == EXACT_MATCH_CONFIDENCE
    assert by_host["www.google-analytics.com"].classification_status == "known_tracker"
    assert by_host["www.google-analytics.com"].match_kind == "explicit_subdomain"
    assert by_host["www.google-analytics.com"].confidence == SUBDOMAIN_MATCH_CONFIDENCE
    assert by_host["www.google-analytics.com"].matched_provider == "Google Analytics"
    for host in (
        "analytics.google.com",
        "google.com",
        "notgoogle-analytics.com",
        "example.com",
        "jsdelivr.net",
        "www.connect.facebook.net",
        "example-hotjar.com",
        "clarity.ms",
        "stats.plausible.io",
        "8.8.8.8",
    ):
        assert by_host[host].classification_status == "unknown", host
        assert by_host[host].matched_provider is None
        assert by_host[host].confidence == UNKNOWN_CONFIDENCE
    assert by_host["cdnjs.cloudflare.com"].classification_status == "known_provider"
    assert by_host["cdn.jsdelivr.net"].classification_status == "known_provider"
    assert by_host["connect.facebook.net"].classification_status == "known_tracker"
    assert by_host["static.hotjar.com"].classification_status == "known_tracker"
    assert by_host["www.clarity.ms"].match_kind == "exact_domain"
    assert by_host["plausible.io"].classification_status == "known_tracker"
    assert by_host["www.googletagmanager.com"].classification_status == "known_provider"
    assert all(item.personal_data_transmission == "not_determined" for item in result.assessments)
    assert all(item.malicious_assessment == "not_assessed" for item in result.assessments)
    assert all(item.dataset_version == DATASET_VERSION for item in result.assessments)
    assert all(item.assessed_at.tzinfo is not None for item in result.assessments)
    ga = by_host["www.google-analytics.com"]
    assert ga.source_reference is not None and ga.source_reference.startswith("https://")
    assert "personal-data" in ga.confidence_basis or "personal data" in ga.confidence_basis.lower() or "transmission" in ga.confidence_basis


def test_missing_hostname_stays_not_assessed_and_storage_is_not_guessed() -> None:
    engine = TrackerIntelligenceEngine()
    collection = _collection(
        cookies=[_cookie(None, name="_ga")],
        network=[_request(None), _request("www.google-analytics.com")],
    )
    result = engine.assess(collection)
    statuses = [item.classification_status for item in result.assessments]
    assert statuses == ["not_assessed", "not_assessed", "known_tracker"]
    assert result.assessments[0].confidence == NOT_ASSESSED_CONFIDENCE
    assert result.assessments[0].detection_method == "tracker_assessment_insufficient_input"
    assert result.counts["known_tracker"] == 1
    assert result.counts["not_assessed"] == 2
    storage_only = engine.assess(_collection())
    assert storage_only.assessments == []
    assert any("Storage keys" in note for note in storage_only.limitations)


def test_evidence_preserves_epistemic_types_and_caller_ids() -> None:
    engine = TrackerIntelligenceEngine()
    collection = _collection(
        network=[
            _request("www.google-analytics.com"),
            _request("cdnjs.cloudflare.com"),
            _request("unknown.example"),
        ],
        cookies=[_cookie(None)],
    )
    result = engine.assess(collection)
    target_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    records = TrackerAssessmentEvidenceCollector().collect(
        target_type=TargetType.WEBSITE,
        target_id=target_id,
        scan_id=scan_id,
        payload={"collection": collection},
    )
    assert len(records) == len(result.assessments)
    assert all(record.target_id == target_id for record in records)
    assert all(record.scan_id == scan_id for record in records)
    assert all(not hasattr(record, "user_id") for record in records)
    kinds = {record.normalized_value.split(":", 1)[0]: record.evidence_type for record in records}
    assert kinds["known_tracker"] == EvidenceType.INFERRED
    assert kinds["known_provider"] == EvidenceType.INFERRED
    assert kinds["unknown"] == EvidenceType.UNKNOWN
    assert kinds["not_assessed"] == EvidenceType.UNKNOWN
    for record in records:
        if record.evidence_type == EvidenceType.UNKNOWN:
            assert record.confidence <= 0.5
        assert record.evidence_category == "tracker_assessment"
        assert "personal data was transmitted" not in record.description or "does not show" in record.description
        blob = record.model_dump_json()
        assert "cookie_value" not in blob
        assert record.additional_metadata["personal_data_transmission"] == "not_determined"
        assert record.additional_metadata["malicious_assessment"] == "not_assessed"
    empty = TrackerAssessmentEvidenceCollector().collect(
        target_type=TargetType.WEBSITE,
        target_id=target_id,
        scan_id=None,
        payload={},
    )
    assert empty == []


def test_scanner_attaches_assessments_without_labeling_example_com(capsys) -> None:
    cm = FakePlaywrightCM(_ok_scenario)
    scanner, _manager = _scanner(cm)
    result = asyncio.run(scanner.inspect_url("https://example.com/privacy"))
    assert result.status == "COMPLETED"
    assert result.tracker_intelligence is not None
    assert result.tracker_intelligence.dataset_version == DATASET_VERSION
    assert result.tracker_intelligence.counts["known_tracker"] == 0
    hosts = [
        item.normalized_hostname
        for item in result.tracker_intelligence.assessments
        if item.classification_status == "known_tracker"
    ]
    assert hosts == []
    assert any(
        item.normalized_hostname == "example.com" and item.classification_status == "unknown"
        for item in result.tracker_intelligence.assessments
    )
    for cookie in result.collection.cookies if result.collection else []:
        assert cookie.tracker_classification == "not_assessed"
