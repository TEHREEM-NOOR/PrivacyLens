"""Match DEX class descriptors to the SDK catalog and prepare evidence.

The input is a ``DexInspection``. This module does not parse an APK, does not
read the permission catalog, and does not insert rows. A prefix match is an
indicator that the SDK's code is in the file. Initialization, execution,
collection, transmission, and vendor receipt stay not established.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from app.apk.dex import DexInspection
from app.apk.sdk_catalog import ANDROID_SDK_CATALOG, SdkCatalog, SdkCatalogEntry
from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType

DETECTION_METHOD = "dex_class_prefix"
CATALOG_SOURCE = "privacylens_android_sdk_catalog"
EVIDENCE_CATEGORY = "android_sdk"
SIGNATURE_CONFIDENCE = 0.7
UNKNOWN_CONFIDENCE = 0.4
MAX_SUPPORTING_CLASSES = 8
_NOT_ESTABLISHED = "not_established"
_USABLE_STATUSES = frozenset({"completed", "partial"})


@dataclass(frozen=True)
class SdkMatch:
    """One catalog signature found in the inspected class descriptors."""

    sdk_id: str
    display_name: str
    vendor: str
    category: str
    matched_prefixes: tuple[str, ...]
    supporting_classes: tuple[str, ...]
    supporting_class_count: int
    documentation_url: str
    signature_note: str
    catalog_version: str
    detection_method: str
    confidence: float
    coverage: str
    analysis_status: str


@dataclass(frozen=True)
class UnmatchedCodeSummary:
    """One summary for inspected descriptors the catalog could not classify."""

    classes_examined: int
    classes_unmatched: int
    coverage: str
    analysis_status: str
    catalog_version: str


@dataclass(frozen=True)
class SdkDetection:
    """Catalog matches for one DEX inspection. The inspection object is unchanged."""

    inspection: DexInspection
    matches: tuple[SdkMatch, ...]
    unmatched: UnmatchedCodeSummary | None


class AndroidSdkService:
    """Enrich a DEX class list with catalog metadata and build evidence objects."""

    def __init__(self, catalog: SdkCatalog | None = None) -> None:
        self.catalog = catalog or ANDROID_SDK_CATALOG

    def analyze(self, inspection: DexInspection) -> SdkDetection:
        if inspection.status not in _USABLE_STATUSES or inspection.classes_examined == 0:
            return SdkDetection(inspection=inspection, matches=(), unmatched=None)
        matches, unmatched_count = _match(inspection, self.catalog)
        unmatched = None
        if unmatched_count:
            unmatched = UnmatchedCodeSummary(
                classes_examined=inspection.classes_examined,
                classes_unmatched=unmatched_count,
                coverage=inspection.coverage,
                analysis_status=inspection.status,
                catalog_version=self.catalog.version,
            )
        return SdkDetection(inspection=inspection, matches=tuple(matches), unmatched=unmatched)

    def prepare_evidence(
        self,
        inspection: DexInspection,
        *,
        target_id: uuid.UUID,
        scan_id: uuid.UUID | None = None,
        observed_at: datetime,
    ) -> list[EvidenceCreate]:
        """Validate INFERRED match records and at most one UNKNOWN summary."""
        return self.evidence_for(
            self.analyze(inspection),
            target_id=target_id,
            scan_id=scan_id,
            observed_at=observed_at,
        )

    def evidence_for(
        self,
        detection: SdkDetection,
        *,
        target_id: uuid.UUID,
        scan_id: uuid.UUID | None = None,
        observed_at: datetime,
    ) -> list[EvidenceCreate]:
        records = [
            _match_evidence(item, detection.inspection, target_id=target_id, scan_id=scan_id, observed_at=observed_at)
            for item in detection.matches
        ]
        if detection.unmatched is not None:
            records.append(
                _unknown_evidence(
                    detection.unmatched,
                    detection.inspection,
                    target_id=target_id,
                    scan_id=scan_id,
                    observed_at=observed_at,
                )
            )
        return records


@dataclass
class _Accumulator:
    entry: SdkCatalogEntry
    prefixes: list[str]
    classes: list[str]
    count: int = 0
    truncated: bool = False


def _match(inspection: DexInspection, catalog: SdkCatalog) -> tuple[list[SdkMatch], int]:
    found: dict[str, _Accumulator] = {}
    order: list[str] = []
    unmatched = 0
    for descriptor in inspection.class_descriptors:
        hits = [
            entry
            for entry in catalog.entries
            if any(descriptor.startswith(prefix) for prefix in entry.prefixes)
        ]
        if not hits:
            unmatched += 1
            continue
        for entry in hits:
            bucket = found.get(entry.sdk_id)
            if bucket is None:
                bucket = _Accumulator(entry=entry, prefixes=[], classes=[])
                found[entry.sdk_id] = bucket
                order.append(entry.sdk_id)
            for prefix in entry.prefixes:
                if descriptor.startswith(prefix) and prefix not in bucket.prefixes:
                    bucket.prefixes.append(prefix)
            bucket.count += 1
            if descriptor not in bucket.classes:
                if len(bucket.classes) < MAX_SUPPORTING_CLASSES:
                    bucket.classes.append(descriptor)
                else:
                    bucket.truncated = True
    matches = [
        SdkMatch(
            sdk_id=found[sdk_id].entry.sdk_id,
            display_name=found[sdk_id].entry.display_name,
            vendor=found[sdk_id].entry.vendor,
            category=found[sdk_id].entry.category,
            matched_prefixes=tuple(found[sdk_id].prefixes),
            supporting_classes=tuple(found[sdk_id].classes),
            supporting_class_count=found[sdk_id].count,
            documentation_url=found[sdk_id].entry.documentation_url,
            signature_note=found[sdk_id].entry.signature_note,
            catalog_version=found[sdk_id].entry.catalog_version,
            detection_method=DETECTION_METHOD,
            confidence=SIGNATURE_CONFIDENCE,
            coverage=inspection.coverage,
            analysis_status=inspection.status,
        )
        for sdk_id in order
    ]
    return matches, unmatched


def _match_evidence(
    item: SdkMatch,
    inspection: DexInspection,
    *,
    target_id: uuid.UUID,
    scan_id: uuid.UUID | None,
    observed_at: datetime,
) -> EvidenceCreate:
    coverage_note = (
        "The inspection is partial, so this finding covers only the class descriptors that were read."
        if item.coverage != "complete"
        else "The bounded class inspection finished within its file, class, time, and output limits."
    )
    return EvidenceCreate(
        scan_id=scan_id,
        target_type=TargetType.MOBILE_APPLICATION,
        target_id=target_id,
        platform=Platform.ANDROID,
        evidence_category=EVIDENCE_CATEGORY,
        evidence_type=EvidenceType.INFERRED,
        title=f"SDK indicator: {item.display_name}",
        description=(
            f"A class descriptor matches the catalog prefix for {item.display_name} ({item.vendor}). "
            "This indicates that code from that SDK is present in the APK. "
            "SDK initialization, SDK execution, personal-information collection, transmission, "
            f"and vendor receipt are not established. {coverage_note}"
        ),
        observed_value={
            "sdk_id": item.sdk_id,
            "display_name": item.display_name,
            "matched_prefixes": list(item.matched_prefixes),
            "supporting_classes": list(item.supporting_classes),
            "supporting_class_count": item.supporting_class_count,
            "detection_method": item.detection_method,
            "catalog_version": item.catalog_version,
            "coverage": item.coverage,
        },
        normalized_value=item.sdk_id,
        source=CATALOG_SOURCE,
        source_reference=item.documentation_url,
        detection_method=item.detection_method,
        confidence=item.confidence,
        observed_at=observed_at,
        additional_metadata={
            "vendor": item.vendor,
            "category": item.category,
            "catalog_version": item.catalog_version,
            "documentation_url": item.documentation_url,
            "signature_note": item.signature_note,
            "analysis_status": item.analysis_status,
            "coverage": item.coverage,
            "classes_examined": inspection.classes_examined,
            "dex_files_inspected": list(inspection.dex_files_inspected),
            "confidence_meaning": "fixed_signature_strength",
            "sdk_initialized": _NOT_ESTABLISHED,
            "sdk_executed": _NOT_ESTABLISHED,
            "personal_data_collection": _NOT_ESTABLISHED,
            "personal_data_transmission": _NOT_ESTABLISHED,
            "vendor_receipt": _NOT_ESTABLISHED,
        },
    )


def _unknown_evidence(
    summary: UnmatchedCodeSummary,
    inspection: DexInspection,
    *,
    target_id: uuid.UUID,
    scan_id: uuid.UUID | None,
    observed_at: datetime,
) -> EvidenceCreate:
    if summary.coverage == "complete":
        coverage_note = (
            "The bounded class inspection finished within its file, class, time, and output limits."
        )
    else:
        coverage_note = "This inspection is partial and is not a complete scan."
    return EvidenceCreate(
        scan_id=scan_id,
        target_type=TargetType.MOBILE_APPLICATION,
        target_id=target_id,
        platform=Platform.ANDROID,
        evidence_category=EVIDENCE_CATEGORY,
        evidence_type=EvidenceType.UNKNOWN,
        title="Unclassified Android code",
        description=(
            f"The SDK catalog cannot classify {summary.classes_unmatched} of "
            f"{summary.classes_examined} inspected class descriptors. {coverage_note} "
            "Unclassified code is not labeled malicious or tracking-related. "
            "This record does not establish that every SDK in the APK is known. "
            "Code the limits did not read is outside this summary."
        ),
        observed_value={
            "classes_examined": summary.classes_examined,
            "classes_unmatched": summary.classes_unmatched,
            "coverage": summary.coverage,
            "analysis_status": summary.analysis_status,
            "catalog_version": summary.catalog_version,
        },
        normalized_value="unclassified_android_code",
        source=CATALOG_SOURCE,
        source_reference=f"sdk-catalog:{summary.catalog_version}",
        detection_method=DETECTION_METHOD,
        confidence=UNKNOWN_CONFIDENCE,
        observed_at=observed_at,
        additional_metadata={
            "catalog_version": summary.catalog_version,
            "classes_examined": summary.classes_examined,
            "classes_unmatched": summary.classes_unmatched,
            "coverage": summary.coverage,
            "analysis_status": summary.analysis_status,
            "dex_files_discovered": inspection.dex_files_discovered,
            "dex_files_inspected": list(inspection.dex_files_inspected),
            "limit_reasons": list(inspection.limit_reasons),
            "confidence_meaning": "catalog_gap_not_a_probability",
            "malicious_assessment": "not_assessed",
            "tracking_assessment": "not_assessed",
        },
    )
