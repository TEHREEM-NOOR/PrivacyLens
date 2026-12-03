"""Bounded DEX inspection results.

The child process lists class descriptors. This module types that result and
checks the child's JSON. It does not import Androguard and it does not match
SDK signatures.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from app.apk.extraction import WorkerPayloadError

ENV_MAX_DEX_FILES = "PRIVACYLENS_DEX_MAX_FILES"
ENV_MAX_CLASSES = "PRIVACYLENS_DEX_MAX_CLASSES"
ENV_MAX_WALK_SECONDS = "PRIVACYLENS_DEX_MAX_SECONDS"
ENV_MAX_OUTPUT_BYTES = "PRIVACYLENS_DEX_MAX_OUTPUT_BYTES"

DEFAULT_MAX_DEX_FILES = 4
DEFAULT_MAX_CLASSES = 2_000
DEFAULT_MAX_WALK_SECONDS = 15.0
DEFAULT_MAX_OUTPUT_BYTES = 262_144

HARD_MAX_DEX_FILES = 16
HARD_MAX_CLASSES = 4_000
HARD_MAX_WALK_SECONDS = 20.0
HARD_MAX_OUTPUT_BYTES = 524_288
MAX_DESCRIPTOR_CHARS = 256

CLASS_DESCRIPTOR = re.compile(r"L[A-Za-z0-9_$/]+;")
DEX_FILE_NAME = re.compile(r"classes(\d*)\.dex")

_STATUSES = ("completed", "partial", "failed", "not_available")
_COVERAGE = {
    "completed": "complete",
    "partial": "partial",
    "failed": "failed",
    "not_available": "not_available",
}
_LIMIT_REASONS = ("class_limit", "dex_file_limit", "analysis_duration", "output_size")
_WARNING_CODES = _LIMIT_REASONS + ("dex_unreadable", "dex_inspection_failed")


@dataclass(frozen=True)
class DexInspectionLimits:
    """Caps for one DEX walk. Hitting a cap makes the result partial."""

    max_dex_files: int = DEFAULT_MAX_DEX_FILES
    max_classes: int = DEFAULT_MAX_CLASSES
    max_walk_seconds: float = DEFAULT_MAX_WALK_SECONDS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        _require_int("max_dex_files", self.max_dex_files, 1, HARD_MAX_DEX_FILES)
        _require_int("max_classes", self.max_classes, 1, HARD_MAX_CLASSES)
        _require_number("max_walk_seconds", self.max_walk_seconds, 0.0, HARD_MAX_WALK_SECONDS)
        _require_int("max_output_bytes", self.max_output_bytes, 16, HARD_MAX_OUTPUT_BYTES)


@dataclass(frozen=True)
class DexInspection:
    """Class descriptors read from official root DEX entries, plus coverage."""

    status: str
    coverage: str
    dex_files_discovered: int
    dex_files_inspected: tuple[str, ...]
    dex_files_unreadable: tuple[str, ...]
    classes_examined: int
    class_descriptors: tuple[str, ...]
    duration_seconds: float
    limit_reasons: tuple[str, ...]
    warnings: tuple[str, ...]
    limits: DexInspectionLimits
    parser: str
    parser_version: str
    isolation: str
    timeout_seconds: float


def read_dex_limits_from_env() -> DexInspectionLimits:
    """Limits for the child. Invalid environment values fall back to defaults."""
    return DexInspectionLimits(
        max_dex_files=_env_int(ENV_MAX_DEX_FILES, DEFAULT_MAX_DEX_FILES, 1, HARD_MAX_DEX_FILES),
        max_classes=_env_int(ENV_MAX_CLASSES, DEFAULT_MAX_CLASSES, 1, HARD_MAX_CLASSES),
        max_walk_seconds=_env_float(
            ENV_MAX_WALK_SECONDS,
            DEFAULT_MAX_WALK_SECONDS,
            0.0,
            HARD_MAX_WALK_SECONDS,
        ),
        max_output_bytes=_env_int(
            ENV_MAX_OUTPUT_BYTES,
            DEFAULT_MAX_OUTPUT_BYTES,
            16,
            HARD_MAX_OUTPUT_BYTES,
        ),
    )


def limits_payload(limits: DexInspectionLimits) -> dict[str, int | float]:
    return {
        "max_dex_files": limits.max_dex_files,
        "max_classes": limits.max_classes,
        "max_walk_seconds": limits.max_walk_seconds,
        "max_output_bytes": limits.max_output_bytes,
    }


def build_dex_inspection(
    raw: object,
    *,
    parser: object,
    parser_version: object,
    timeout_seconds: float,
) -> DexInspection:
    """Accept one child ``dex`` object. Reject a shape this version does not know."""
    if not isinstance(raw, dict):
        raise WorkerPayloadError()
    status = raw.get("status")
    coverage = raw.get("coverage")
    if status not in _STATUSES or coverage != _COVERAGE[status]:
        raise WorkerPayloadError()
    limits = _limits(raw.get("limits"))
    discovered = _count(raw.get("dex_files_discovered"), HARD_MAX_DEX_FILES)
    inspected = _names(raw.get("dex_files_inspected"), limit=limits.max_dex_files)
    unreadable = _names(raw.get("dex_files_unreadable"), limit=limits.max_dex_files)
    if len(set(inspected) & set(unreadable)) or discovered < len(inspected) + len(unreadable):
        raise WorkerPayloadError()
    descriptors = _descriptors(raw.get("class_descriptors"), limit=limits.max_classes)
    classes_examined = _count(raw.get("classes_examined"), limits.max_classes)
    if classes_examined != len(descriptors):
        raise WorkerPayloadError()
    reasons = _codes(raw.get("limit_reasons"), allowed=_LIMIT_REASONS)
    warnings = _codes(raw.get("warnings"), allowed=_WARNING_CODES)
    duration = _duration(raw.get("duration_seconds"))
    if status == "completed" and (reasons or unreadable or warnings):
        raise WorkerPayloadError()
    if status == "not_available" and (discovered or inspected or unreadable or descriptors or reasons):
        raise WorkerPayloadError()
    if status == "failed" and descriptors:
        raise WorkerPayloadError()
    if status == "partial" and not reasons and not unreadable:
        raise WorkerPayloadError()
    if parser != "androguard" or parser_version != "4.1.4":
        raise WorkerPayloadError()
    return DexInspection(
        status=status,
        coverage=coverage,
        dex_files_discovered=discovered,
        dex_files_inspected=inspected,
        dex_files_unreadable=unreadable,
        classes_examined=classes_examined,
        class_descriptors=descriptors,
        duration_seconds=duration,
        limit_reasons=reasons,
        warnings=warnings,
        limits=limits,
        parser="androguard",
        parser_version="4.1.4",
        isolation="child_process",
        timeout_seconds=timeout_seconds,
    )


def _limits(raw: object) -> DexInspectionLimits:
    if not isinstance(raw, dict):
        raise WorkerPayloadError()
    try:
        return DexInspectionLimits(
            max_dex_files=raw.get("max_dex_files"),  # type: ignore[arg-type]
            max_classes=raw.get("max_classes"),  # type: ignore[arg-type]
            max_walk_seconds=raw.get("max_walk_seconds"),  # type: ignore[arg-type]
            max_output_bytes=raw.get("max_output_bytes"),  # type: ignore[arg-type]
        )
    except (TypeError, ValueError):
        raise WorkerPayloadError() from None


def _count(raw: object, high: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0 or raw > high:
        raise WorkerPayloadError()
    return raw


def _duration(raw: object) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw < 0 or raw > 120:
        raise WorkerPayloadError()
    return float(raw)


def _names(raw: object, *, limit: int) -> tuple[str, ...]:
    if not isinstance(raw, list) or len(raw) > limit:
        raise WorkerPayloadError()
    names: list[str] = []
    for item in raw:
        if not isinstance(item, str) or DEX_FILE_NAME.fullmatch(item) is None or item in names:
            raise WorkerPayloadError()
        names.append(item)
    return tuple(names)


def _descriptors(raw: object, *, limit: int) -> tuple[str, ...]:
    if not isinstance(raw, list) or len(raw) > limit:
        raise WorkerPayloadError()
    names: list[str] = []
    for item in raw:
        if (
            not isinstance(item, str)
            or len(item) > MAX_DESCRIPTOR_CHARS
            or CLASS_DESCRIPTOR.fullmatch(item) is None
        ):
            raise WorkerPayloadError()
        names.append(item)
    return tuple(names)


def _codes(raw: object, *, allowed: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(raw, list) or len(raw) > len(allowed):
        raise WorkerPayloadError()
    found: list[str] = []
    for item in raw:
        if item not in allowed or item in found:
            raise WorkerPayloadError()
        found.append(item)
    return tuple(found)


def _require_int(name: str, value: object, low: int, high: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < low or value > high:
        raise ValueError(f"{name} is outside the DEX inspection bounds.")


def _require_number(name: str, value: object, low: float, high: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < low or value > high:
        raise ValueError(f"{name} is outside the DEX inspection bounds.")


def _env_int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return min(max(value, low), high)


def _env_float(name: str, default: float, low: float, high: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return min(max(value, low), high)
