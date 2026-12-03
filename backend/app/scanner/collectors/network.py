"""Network metadata collector.

Records redacted request URLs, method, resource type, initiator, party, and
response status when a response exists. Failed requests stay failed with an
empty status. Headers, cookies, and bodies are not read.

Request objects are correlated with weak references so a recycled id cannot
attach a later request to an earlier observation, and the request object itself
is not retained.
"""

import weakref
from datetime import datetime, timezone
from typing import Any

from app.scanner.collectors.request_facts import (
    extract_request_facts,
    failure_text,
    read_response_attr,
)
from app.scanner.observations import NetworkRequestObservation, normalize_status_code
from app.scanner.party import normalize_hostname
from app.scanner.redaction import redact_url, sanitize_failure_reason


class NetworkCollector:
    """Collect request and response metadata from Playwright lifecycle objects."""

    def __init__(self, *, max_items: int = 500) -> None:
        if isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < 1:
            raise ValueError("max_items must be a positive integer.")
        self._initial_max_items = max_items
        self.max_items = max_items
        self.truncated = False
        self.observations: list[NetworkRequestObservation] = []
        self._by_identity: dict[int, tuple[weakref.ReferenceType[Any] | None, NetworkRequestObservation]] = {}

    def reset(self) -> None:
        self.observations.clear()
        self._by_identity.clear()
        self.truncated = False
        self.max_items = self._initial_max_items

    def apply_cap(self, cap: int) -> None:
        """Lower the cap to the scanner request limit. Does not raise it."""
        if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
            return
        self.max_items = min(self.max_items, cap)

    def _lookup(self, request: Any) -> NetworkRequestObservation | None:
        found = self._by_identity.get(id(request))
        if found is None:
            return None
        token, observation = found
        if token is None or token() is request:
            return observation
        return None

    def _bind(self, request: Any, observation: NetworkRequestObservation) -> None:
        try:
            token: weakref.ReferenceType[Any] | None = weakref.ref(request)
        except TypeError:
            token = None
        self._by_identity[id(request)] = (token, observation)

    def observe_request(
        self,
        request: Any,
        *,
        target_hostname: str | None,
        scan_id: str | None,
    ) -> NetworkRequestObservation | None:
        """Record one request. Further requests past the cap are counted as truncated."""
        existing = self._lookup(request)
        if existing is not None:
            return existing
        if len(self.observations) >= self.max_items:
            self.truncated = True
            return None
        facts = extract_request_facts(request, target_hostname=target_hostname)
        observation = NetworkRequestObservation(
            request_url=facts.request_url,
            hostname=facts.hostname,
            http_method=facts.http_method,
            resource_type=facts.resource_type,
            initiator=facts.initiator,
            initiator_status=facts.initiator_status,  # type: ignore[arg-type]
            party_type=facts.party_type,
            observed_at=datetime.now(timezone.utc),
            scan_id=scan_id,
            target_hostname=normalize_hostname(target_hostname),
        )
        self.observations.append(observation)
        self._bind(request, observation)
        return observation

    def _match_url(self, redacted_url: str | None) -> NetworkRequestObservation | None:
        if not redacted_url:
            return None
        for observation in self.observations:
            if observation.request_url == redacted_url and not observation.response_observed:
                return observation
        return None

    def observe_response(
        self,
        response: Any,
        *,
        target_hostname: str | None,
        scan_id: str | None,
    ) -> NetworkRequestObservation | None:
        """Attach a status when a response exists. A missing request still records metadata."""
        status = normalize_status_code(read_response_attr(response, "status"))
        request = read_response_attr(response, "request")
        existing: NetworkRequestObservation | None = None
        if request is not None:
            existing = self._lookup(request)
            if existing is None:
                existing = self.observe_request(
                    request,
                    target_hostname=target_hostname,
                    scan_id=scan_id,
                )
        if existing is None:
            response_url = read_response_attr(response, "url")
            existing = self._match_url(redact_url(response_url if isinstance(response_url, str) else None))
        if existing is None:
            return None
        if status is not None:
            existing.status_code = status
        existing.response_observed = True
        return existing

    def mark_failed(
        self,
        request: Any,
        reason: str | None = None,
    ) -> NetworkRequestObservation | None:
        """Mark an already observed request as failed.

        Requests that were never accepted (for example SSRF blocks) are ignored
        so their URLs are not copied into the network collection.
        """
        existing = self._lookup(request)
        if existing is None:
            facts = extract_request_facts(request, target_hostname=None)
            existing = self._match_url(facts.request_url)
        if existing is None:
            return None
        existing.request_failed = True
        if reason is not None:
            failure_reason = sanitize_failure_reason(reason)
        else:
            failure_reason = failure_text(request)
        existing.failure_reason = failure_reason or "request_failed"
        return existing
