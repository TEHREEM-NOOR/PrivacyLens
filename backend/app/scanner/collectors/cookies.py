"""Cookie metadata collector.

Reads the Playwright browser-context cookie jar. Cookie values are never copied
onto observations, into exceptions, or into logs. A cookie is not labeled a tracker
and is not given a purpose.
"""

import inspect
from datetime import datetime, timezone
from typing import Any

from app.scanner.collectors.errors import CollectorExecutionError
from app.scanner.observations import CookieObservation, read_flag
from app.scanner.observations import normalize_same_site
from app.scanner.party import classify_party
from app.scanner.redaction import looks_like_secret_material
from app.scanner.party import normalize_hostname


def _persistence(expires: object) -> tuple[str, datetime | None]:
    """Classify session versus persistent cookies.

    Playwright uses -1 for session cookies. A missing or non-numeric expiry stays
    unknown instead of being reported as a session cookie.
    """
    if isinstance(expires, bool) or not isinstance(expires, (int, float)):
        return "unknown", None
    if expires < 0:
        return "session", None
    if expires == 0:
        return "unknown", None
    try:
        expires_at = datetime.fromtimestamp(float(expires), tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "unknown", None
    return "persistent", expires_at


def _cookie_name(value: object) -> tuple[str | None, str]:
    if not isinstance(value, str):
        return None, "unavailable"
    cleaned = value.replace("\r", "").replace("\n", "").strip()
    if not cleaned:
        return None, "unavailable"
    if looks_like_secret_material(cleaned) or len(cleaned) > 255:
        return "[REDACTED_NAME]", "redacted"
    return cleaned[:255], "observed"


def _cookie_domain(value: object) -> tuple[str | None, str]:
    if not isinstance(value, str):
        return None, "unavailable"
    raw = value.strip().lower()
    if not raw or any(char.isspace() for char in raw):
        return None, "unavailable"
    leading_dot = raw.startswith(".")
    host = normalize_hostname(raw)
    if host is None or looks_like_secret_material(host):
        return None, "unavailable"
    return (f".{host}" if leading_dot else host), "observed"


def _cookie_path(value: object) -> tuple[str | None, str]:
    if not isinstance(value, str):
        return None, "unavailable"
    cleaned = value.replace("\r", "").replace("\n", "").strip()
    if not cleaned:
        return None, "unavailable"
    if looks_like_secret_material(cleaned) or len(cleaned) > 512:
        return "[REDACTED_PATH]", "redacted"
    return cleaned[:512], "observed"


class CookieCollector:
    """Collect cookie metadata from Playwright context cookies or raw jar dicts."""

    def __init__(self, *, max_items: int = 300) -> None:
        if isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < 1:
            raise ValueError("max_items must be a positive integer.")
        self._initial_max_items = max_items
        self.max_items = max_items
        self.truncated = False
        self.observations: list[CookieObservation] = []

    def reset(self) -> None:
        self.observations.clear()
        self.truncated = False
        self.max_items = self._initial_max_items

    def collect_from_raw(
        self,
        raw_cookies: object,
        *,
        target_hostname: str | None,
        scan_id: str | None,
    ) -> list[CookieObservation]:
        """Map jar entries to metadata. The ``value`` field is never read."""
        if not isinstance(raw_cookies, list):
            raise CollectorExecutionError("Cookie collection received an unexpected jar payload.")
        observed_at = datetime.now(timezone.utc)
        hostname = normalize_hostname(target_hostname)
        collected: list[CookieObservation] = []
        for entry in raw_cookies:
            if len(collected) >= self.max_items:
                self.truncated = True
                break
            if not isinstance(entry, dict):
                continue
            name, name_status = _cookie_name(entry.get("name"))
            domain, domain_status = _cookie_domain(entry.get("domain"))
            path, path_status = _cookie_path(entry.get("path"))
            persistence, expires_at = _persistence(entry.get("expires") if "expires" in entry else None)
            same_site, same_site_status = normalize_same_site(entry.get("sameSite"))
            party = classify_party(domain, hostname) if domain_status == "observed" else "unknown"
            collected.append(
                CookieObservation(
                    name=name,
                    name_status=name_status,  # type: ignore[arg-type]
                    domain=domain,
                    domain_status=domain_status,  # type: ignore[arg-type]
                    path=path,
                    path_status=path_status,  # type: ignore[arg-type]
                    expires_at=expires_at,
                    secure=read_flag(entry, "secure"),
                    http_only=read_flag(entry, "httpOnly", "http_only"),
                    same_site=same_site,
                    same_site_status=same_site_status,
                    persistence_type=persistence,  # type: ignore[arg-type]
                    party_type=party,
                    observed_at=observed_at,
                    scan_id=scan_id,
                    target_hostname=hostname,
                )
            )
        return collected

    async def collect_from_page(
        self,
        page: Any,
        *,
        target_hostname: str | None,
        scan_id: str | None,
    ) -> list[CookieObservation]:
        """Read ``BrowserContext.cookies()`` and store metadata only."""
        try:
            browser_context = getattr(page, "context", None)
        except Exception:
            raise CollectorExecutionError("Browser context is unavailable for cookie collection.") from None
        if browser_context is None:
            raise CollectorExecutionError("Browser context is unavailable for cookie collection.")
        try:
            cookies_fn = getattr(browser_context, "cookies", None)
        except Exception:
            raise CollectorExecutionError("Browser context cookie API is unavailable.") from None
        if not callable(cookies_fn):
            raise CollectorExecutionError("Browser context cookie API is unavailable.")
        try:
            raw = cookies_fn()
            if inspect.isawaitable(raw):
                raw = await raw
        except Exception:
            raise CollectorExecutionError("Browser context cookie API failed.") from None
        found = self.collect_from_raw(raw, target_hostname=target_hostname, scan_id=scan_id)
        self.observations.extend(found)
        return found
