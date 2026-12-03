"""Unit tests for Unified Evidence schema validation, epistemic separation, and redaction."""

import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType


def _base_payload(**overrides):
    data = {
        "target_type": TargetType.WEBSITE,
        "target_id": uuid.uuid4(),
        "platform": Platform.WEB,
        "evidence_category": "cookie",
        "evidence_type": EvidenceType.OBSERVED,
        "title": "Analytics cookie detected",
        "description": "Cookie _ga observed in browser cookie jar.",
        "observed_value": {"name": "_ga", "domain": ".example.com"},
        "normalized_value": "_ga",
        "source": "playwright_scanner",
        "source_reference": "https://example.com",
        "detection_method": "browser_cookie_jar",
        "confidence": 1.0,
        "observed_at": datetime.now(timezone.utc),
        "additional_metadata": {"http_only": False},
    }
    data.update(overrides)
    return data


def test_evidence_valid_observed_record():
    record = EvidenceCreate(**_base_payload())
    assert record.evidence_type == EvidenceType.OBSERVED
    assert record.confidence == 1.0


def test_evidence_rejects_out_of_range_confidence():
    with pytest.raises(ValidationError):
        EvidenceCreate(**_base_payload(confidence=1.5))
    with pytest.raises(ValidationError):
        EvidenceCreate(**_base_payload(confidence=-0.1))


def test_evidence_blocks_llm_or_ml_as_observed():
    with pytest.raises(ValidationError, match="OBSERVED"):
        EvidenceCreate(
            **_base_payload(
                evidence_type=EvidenceType.OBSERVED,
                detection_method="ml_classifier",
            )
        )
    with pytest.raises(ValidationError, match="OBSERVED"):
        EvidenceCreate(
            **_base_payload(
                evidence_type=EvidenceType.OBSERVED,
                source="llm_assistant",
            )
        )


def test_evidence_rejects_high_confidence_unknown():
    with pytest.raises(ValidationError, match="UNKNOWN"):
        EvidenceCreate(
            **_base_payload(
                evidence_type=EvidenceType.UNKNOWN,
                confidence=0.9,
            )
        )


def test_evidence_redacts_credential_fields():
    record = EvidenceCreate(
        **_base_payload(
            observed_value={"name": "sessionid", "cookie_value": "super-secret-value"},
            additional_metadata={"access_token": "bearer-xyz", "safe_key": "ok"},
        )
    )
    assert record.observed_value["cookie_value"] == "[REDACTED_CREDENTIAL]"
    assert record.additional_metadata["access_token"] == "[REDACTED_CREDENTIAL]"
    assert record.additional_metadata["safe_key"] == "ok"
