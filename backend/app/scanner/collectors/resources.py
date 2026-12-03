"""External script, stylesheet, and third-party resource collector.

An external script is recorded as a loaded resource. It is not labeled a tracker
or malicious, and an unrecognized domain stays unknown.
"""

from datetime import datetime, timezone
from typing import Any

from app.scanner.collectors.request_facts import extract_request_facts, should_collect_resource
from app.scanner.observations import ExternalResourceObservation
from app.scanner.party import normalize_hostname


class ResourceCollector:
    """Collect external resource metadata from request lifecycle objects."""

    def __init__(self, *, max_items: int = 300) -> None:
        if isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < 1:
            raise ValueError("max_items must be a positive integer.")
        self._initial_max_items = max_items
        self.max_items = max_items
        self.truncated = False
        self.observations: list[ExternalResourceObservation] = []

    def reset(self) -> None:
        self.observations.clear()
        self.truncated = False
        self.max_items = self._initial_max_items

    def apply_cap(self, cap: int) -> None:
        if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
            return
        self.max_items = min(self.max_items, cap)

    def observe_request(
        self,
        request: Any,
        *,
        target_hostname: str | None,
        scan_id: str | None,
    ) -> ExternalResourceObservation | None:
        """Record a script, stylesheet, or third-party resource."""
        facts = extract_request_facts(request, target_hostname=target_hostname)
        if not should_collect_resource(facts):
            return None
        if len(self.observations) >= self.max_items:
            self.truncated = True
            return None
        observation = ExternalResourceObservation(
            resource_url=facts.request_url,
            hostname=facts.hostname,
            resource_type=facts.resource_type,
            party_type=facts.party_type,
            observed_at=datetime.now(timezone.utc),
            scan_id=scan_id,
            target_hostname=normalize_hostname(target_hostname),
        )
        self.observations.append(observation)
        return observation
