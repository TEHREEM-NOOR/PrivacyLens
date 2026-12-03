"""Per-scan execution context tracking redirects, resource consumption, and blocked events."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.scanner.config import ScanConfig
from app.scanner.exceptions import ResourceLimitExceededError
from app.scanner.url_security import ValidatedTarget


@dataclass
class BlockedRequestRecord:
    """Audit record of an outbound or redirected URL blocked by SSRF/limit policy."""

    url: str
    reason: str
    recorded_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ScanContext:
    """Mutable per-scan state isolated to a single controlled navigation session."""

    target: ValidatedTarget
    config: ScanConfig
    scan_id: uuid.UUID = field(default_factory=uuid.uuid4)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    request_count: int = 0
    total_bytes_received: int = 0
    redirect_chain: list[str] = field(default_factory=list)
    blocked_requests: list[BlockedRequestRecord] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def increment_request(self) -> None:
        self.request_count += 1
        if self.request_count > self.config.max_requests:
            raise ResourceLimitExceededError(
                f"Maximum request count ({self.config.max_requests}) exceeded."
            )

    def record_redirect(self, destination_url: str) -> None:
        self.redirect_chain.append(destination_url)
        if len(self.redirect_chain) > self.config.max_redirects:
            raise ResourceLimitExceededError(
                f"Maximum redirect count ({self.config.max_redirects}) exceeded."
            )

    def add_response_bytes(self, byte_count: int) -> None:
        if byte_count < 0:
            return
        if byte_count > self.config.max_response_bytes:
            raise ResourceLimitExceededError(
                f"Single response size ({byte_count} bytes) exceeded limit "
                f"({self.config.max_response_bytes} bytes)."
            )
        self.total_bytes_received += byte_count
        if self.total_bytes_received > self.config.max_total_bytes:
            raise ResourceLimitExceededError(
                f"Total scan transfer ({self.total_bytes_received} bytes) exceeded limit "
                f"({self.config.max_total_bytes} bytes)."
            )

    def record_blocked(self, url: str, reason: str) -> None:
        self.blocked_requests.append(BlockedRequestRecord(url=url, reason=reason))
