"""localStorage and sessionStorage metadata collector.

The page script measures value length inside the browser and returns keys only.
Cross-origin frames and browser policy can hide storage; those frames are recorded
as inaccessible and do not abort the scan. Raw values are never stored.
"""

import inspect
from datetime import datetime, timezone
from typing import Any

from app.scanner.observations import StorageObservation, safe_access_error
from app.scanner.party import normalize_hostname
from app.scanner.redaction import classify_storage_key, redact_url

# Values stay in the page. Only the key and its length are returned.
STORAGE_PROBE_JAVASCRIPT = """(maxEntries) => {
  const limit = Number.isInteger(maxEntries) && maxEntries > 0 ? maxEntries : 300;
  function probe(store) {
    try {
      if (!store) {
        return { accessible: false, error: "storage_unavailable", entries: [], truncated: false };
      }
      const entries = [];
      let truncated = false;
      const total = store.length;
      for (let i = 0; i < total; i += 1) {
        if (entries.length >= limit) {
          truncated = true;
          break;
        }
        const key = store.key(i);
        let valueLength = null;
        try {
          const raw = store.getItem(key);
          if (typeof raw === "string") {
            valueLength = raw.length;
          } else if (raw !== null && raw !== undefined) {
            valueLength = String(raw).length;
          }
        } catch (err) {
          valueLength = null;
        }
        entries.push({
          key: key === null || key === undefined ? null : String(key),
          valueLength: valueLength
        });
      }
      return { accessible: true, error: null, entries: entries, truncated: truncated };
    } catch (err) {
      let errorName = "SecurityError";
      try {
        if (err && typeof err.name === "string" && /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(err.name)) {
          errorName = err.name;
        }
      } catch (inner) {
        errorName = "SecurityError";
      }
      return { accessible: false, error: errorName, entries: [], truncated: false };
    }
  }
  let origin = null;
  try {
    origin = String(location.origin);
  } catch (err) {
    origin = null;
  }
  const localStorageResult = probe(window.localStorage);
  const sessionStorageResult = probe(window.sessionStorage);
  return {
    origin: origin,
    truncated: Boolean(localStorageResult.truncated || sessionStorageResult.truncated),
    localStorage: localStorageResult,
    sessionStorage: sessionStorageResult
  };
}"""


def _as_length(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value > 5_000_000:
        return None
    return value


def _origin(value: object) -> str | None:
    if value == "null":
        return "null"
    return redact_url(value)


class StorageCollector:
    """Collect storage key metadata from a Playwright page and its frames."""

    def __init__(self, *, max_items: int = 300, max_frames: int = 15) -> None:
        if isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < 1:
            raise ValueError("max_items must be a positive integer.")
        if isinstance(max_frames, bool) or not isinstance(max_frames, int) or max_frames < 1:
            raise ValueError("max_frames must be a positive integer.")
        self._initial_max_items = max_items
        self._initial_max_frames = max_frames
        self.max_items = max_items
        self.max_frames = max_frames
        self.truncated = False
        self.observations: list[StorageObservation] = []

    def reset(self) -> None:
        self.observations.clear()
        self.truncated = False
        self.max_items = self._initial_max_items
        self.max_frames = self._initial_max_frames

    def _stamp(
        self,
        *,
        storage_type: str,
        frame_url: str | None,
        origin: str | None,
        target_url: str | None,
        target_hostname: str | None,
        scan_id: str | None,
        observed_at: datetime,
        is_accessible: bool,
        entry_state: str,
        key_name: str | None = None,
        key_name_status: str = "unavailable",
        key_name_sensitivity: str = "unknown",
        value_length: int | None = None,
        access_error: str | None = None,
    ) -> StorageObservation:
        return StorageObservation(
            storage_type=storage_type,  # type: ignore[arg-type]
            key_name=key_name,
            key_name_status=key_name_status,  # type: ignore[arg-type]
            key_name_sensitivity=key_name_sensitivity,  # type: ignore[arg-type]
            origin=origin,
            frame_url=frame_url,
            target_url=target_url,
            target_hostname=target_hostname,
            scan_id=scan_id,
            observed_at=observed_at,
            is_accessible=is_accessible,
            entry_state=entry_state,  # type: ignore[arg-type]
            value_length=value_length,
            access_error=access_error,
        )

    def _inaccessible(
        self,
        frame_url: str | None,
        access_error: str,
        *,
        origin: str | None,
        target_url: str | None,
        target_hostname: str | None,
        scan_id: str | None,
        observed_at: datetime,
    ) -> list[StorageObservation]:
        safe_error = safe_access_error(access_error, fallback="evaluation_failed")
        return [
            self._stamp(
                storage_type=storage_type,
                frame_url=frame_url,
                origin=origin,
                target_url=target_url,
                target_hostname=target_hostname,
                scan_id=scan_id,
                observed_at=observed_at,
                is_accessible=False,
                entry_state="inaccessible",
                access_error=safe_error,
            )
            for storage_type in ("local_storage", "session_storage")
        ]

    def parse_probe(
        self,
        probe: object,
        *,
        frame_url: str | None,
        target_url: str | None,
        target_hostname: str | None,
        scan_id: str | None,
        observed_at: datetime | None = None,
    ) -> list[StorageObservation]:
        """Parse a probe result. A ``value`` field on an entry is ignored."""
        stamped = observed_at or datetime.now(timezone.utc)
        hostname = normalize_hostname(target_hostname)
        safe_frame = redact_url(frame_url) if frame_url else None
        context = {
            "frame_url": safe_frame,
            "target_url": redact_url(target_url) if target_url else None,
            "target_hostname": hostname,
            "scan_id": scan_id,
            "observed_at": stamped,
        }
        if not isinstance(probe, dict):
            return self._inaccessible(
                safe_frame,
                "malformed_probe",
                origin=None,
                target_url=context["target_url"],
                target_hostname=hostname,
                scan_id=scan_id,
                observed_at=stamped,
            )
        if probe.get("truncated") is True:
            self.truncated = True
        origin = _origin(probe.get("origin"))
        results: list[StorageObservation] = []
        for storage_type, field in (
            ("local_storage", "localStorage"),
            ("session_storage", "sessionStorage"),
        ):
            results.extend(
                self._parse_section(
                    storage_type,
                    probe.get(field),
                    origin=origin,
                    **context,
                )
            )
        return results

    def _parse_section(
        self,
        storage_type: str,
        section: object,
        *,
        origin: str | None,
        frame_url: str | None,
        target_url: str | None,
        target_hostname: str | None,
        scan_id: str | None,
        observed_at: datetime,
    ) -> list[StorageObservation]:
        common = {
            "storage_type": storage_type,
            "frame_url": frame_url,
            "origin": origin,
            "target_url": target_url,
            "target_hostname": target_hostname,
            "scan_id": scan_id,
            "observed_at": observed_at,
        }
        if not isinstance(section, dict):
            return [
                self._stamp(
                    **common,
                    is_accessible=False,
                    entry_state="inaccessible",
                    access_error="malformed_probe",
                )
            ]
        if section.get("accessible") is not True:
            return [
                self._stamp(
                    **common,
                    is_accessible=False,
                    entry_state="inaccessible",
                    access_error=safe_access_error(section.get("error"), fallback="unreadable"),
                )
            ]
        entries = section.get("entries")
        if not isinstance(entries, list):
            return [
                self._stamp(
                    **common,
                    is_accessible=False,
                    entry_state="inaccessible",
                    access_error="malformed_probe",
                )
            ]
        if section.get("truncated") is True:
            self.truncated = True
        parsed: list[StorageObservation] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            # Only key and valueLength are consulted. entry["value"] is ignored.
            key_name, key_status, sensitivity = classify_storage_key(entry.get("key"))
            parsed.append(
                self._stamp(
                    **common,
                    is_accessible=True,
                    entry_state="key",
                    key_name=key_name,
                    key_name_status=key_status,
                    key_name_sensitivity=sensitivity,
                    value_length=_as_length(entry.get("valueLength")),
                    access_error=None,
                )
            )
        if not parsed:
            return [
                self._stamp(
                    **common,
                    is_accessible=True,
                    entry_state="empty",
                    key_name=None,
                    key_name_status="unavailable",
                    key_name_sensitivity="unknown",
                )
            ]
        return parsed

    def _extend(self, found: list[StorageObservation]) -> None:
        for item in found:
            if len(self.observations) >= self.max_items:
                self.truncated = True
                return
            self.observations.append(item)

    def _select_frames(self, page: Any) -> list[Any]:
        try:
            raw = getattr(page, "frames", None)
        except Exception:
            raw = None
        frames = list(raw) if isinstance(raw, list) and raw else [page]
        if len(frames) > self.max_frames:
            self.truncated = True
            return frames[: self.max_frames]
        return frames

    async def _read_frame(
        self,
        frame: Any,
        *,
        target_url: str | None,
        target_hostname: str | None,
        scan_id: str | None,
        observed_at: datetime,
    ) -> list[StorageObservation]:
        try:
            frame_url = getattr(frame, "url", None)
        except Exception:
            frame_url = None
        safe_frame_url = redact_url(frame_url if isinstance(frame_url, str) else None)
        try:
            evaluate = getattr(frame, "evaluate", None)
        except Exception:
            evaluate = None
        context = {
            "origin": None,
            "target_url": target_url,
            "target_hostname": target_hostname,
            "scan_id": scan_id,
            "observed_at": observed_at,
        }
        if not callable(evaluate):
            return self._inaccessible(safe_frame_url, "storage_api_unavailable", **context)
        try:
            probe = evaluate(STORAGE_PROBE_JAVASCRIPT, self.max_items)
            if inspect.isawaitable(probe):
                probe = await probe
        except Exception:
            return self._inaccessible(safe_frame_url, "evaluation_failed", **context)
        return self.parse_probe(
            probe,
            frame_url=safe_frame_url,
            target_url=target_url,
            target_hostname=target_hostname,
            scan_id=scan_id,
            observed_at=observed_at,
        )

    async def collect_from_page(
        self,
        page: Any,
        *,
        target_hostname: str | None,
        scan_id: str | None,
        target_url: str | None,
    ) -> list[StorageObservation]:
        """Probe each frame. One inaccessible frame does not discard the others."""
        observed_at = datetime.now(timezone.utc)
        collected: list[StorageObservation] = []
        for frame in self._select_frames(page):
            try:
                found = await self._read_frame(
                    frame,
                    target_url=target_url,
                    target_hostname=target_hostname,
                    scan_id=scan_id,
                    observed_at=observed_at,
                )
            except Exception:
                found = self._inaccessible(
                    None,
                    "evaluation_failed",
                    origin=None,
                    target_url=target_url,
                    target_hostname=normalize_hostname(target_hostname),
                    scan_id=scan_id,
                    observed_at=observed_at,
                )
            collected.extend(found)
        self._extend(collected)
        return collected
