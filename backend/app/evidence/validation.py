"""Domain validation and secret sanitization rules for unified evidence records."""

from typing import Any

SENSITIVE_EVIDENCE_KEYS = {
    "password",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "session_token",
    "auth_token",
    "cookie_value",
    "raw_cookie",
    "authorization",
    "private_key",
}

INFERENCE_METHODS = {"ml_classifier", "heuristic_inference", "llm_interpretation"}


def sanitize_evidence_payload(value: Any) -> Any:
    """Strip sensitive credential/token fields before persisting evidence metadata."""
    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED_CREDENTIAL]"
                if key.lower() in SENSITIVE_EVIDENCE_KEYS
                else sanitize_evidence_payload(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize_evidence_payload(item) for item in value]
    return value


def validate_evidence_consistency(
    *,
    evidence_type: str,
    detection_method: str,
    confidence: float,
    source: str,
) -> None:
    """Ensure epistemic integrity across OBSERVED, DECLARED, INFERRED, and UNKNOWN records."""
    normalized_method = detection_method.strip().lower()
    normalized_source = source.strip().lower()

    if evidence_type == "OBSERVED" and normalized_method in INFERENCE_METHODS:
        raise ValueError(
            "Inferred or LLM-derived conclusions cannot be recorded with evidence_type='OBSERVED'."
        )

    if evidence_type == "OBSERVED" and "llm" in normalized_source:
        raise ValueError(
            "LLM outputs cannot be stored as 'OBSERVED' evidence; use 'INFERRED'."
        )

    if evidence_type == "UNKNOWN" and confidence > 0.5:
        raise ValueError(
            "Records with evidence_type='UNKNOWN' must not carry high confidence (> 0.5)."
        )
