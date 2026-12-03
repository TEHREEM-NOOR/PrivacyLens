"""Attach catalog text to manifest permission declarations and prepare evidence.

The input is the permission tuple from ``ApkManifestExtraction``. This module
does not change that tuple, does not parse an APK, and does not insert rows.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from app.apk.extraction import DECLARED, PermissionDeclaration
from app.apk.permission_catalog import ANDROID_PERMISSION_CATALOG, PermissionCatalog, PermissionCatalogEntry
from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType

_ORM_EVIDENCE_STATUS = "OBSERVED — STATIC DECLARATION"
_NOT_ESTABLISHED = "not_established"
_UNKNOWN_EVIDENCE = "UNKNOWN"


class PermissionEvidenceError(ValueError):
    """A declaration cannot be turned into evidence without inventing a name."""


@dataclass(frozen=True)
class CatalogValue:
    """A catalog field that was either copied or explicitly missing."""

    availability: str
    value: str | None


@dataclass(frozen=True)
class EnrichedPermission:
    """One manifest declaration plus a catalog lookup.

    ``runtime_grant`` and ``runtime_use`` stay ``not_established``. The catalog
    match does not change that.
    """

    permission_name: str | None
    name_availability: str
    manifest_element: str
    max_sdk_version: CatalogValue
    catalog_status: str
    description: CatalogValue
    category: CatalogValue
    protection_level: CatalogValue
    privacy_relevance: CatalogValue
    documentation_reference: CatalogValue
    protection_level_reference: CatalogValue
    catalog_version: str
    source: str
    source_reference: str
    detection_method: str
    evidence_type: str
    runtime_grant: str
    runtime_use: str


class AndroidPermissionService:
    """Enrich declared permissions and build ``EvidenceCreate`` values."""

    def __init__(self, catalog: PermissionCatalog | None = None) -> None:
        self.catalog = catalog or ANDROID_PERMISSION_CATALOG

    def enrich(self, permissions: Sequence[PermissionDeclaration]) -> tuple[EnrichedPermission, ...]:
        return tuple(self._enrich_one(item) for item in permissions)

    def prepare_evidence(
        self,
        permissions: Sequence[PermissionDeclaration],
        *,
        target_id: uuid.UUID,
        scan_id: uuid.UUID | None = None,
        observed_at: datetime,
    ) -> list[EvidenceCreate]:
        """Validate one DECLARED record per declaration. Does not insert it."""
        return [
            self._to_evidence(item, target_id=target_id, scan_id=scan_id, observed_at=observed_at)
            for item in self.enrich(permissions)
        ]

    def _enrich_one(self, declaration: PermissionDeclaration) -> EnrichedPermission:
        name = declaration.name.value
        permission_name = name if isinstance(name, str) else None
        entry = self.catalog.get(permission_name) if permission_name else None
        status = "matched" if entry is not None else "unknown"
        return EnrichedPermission(
            permission_name=permission_name,
            name_availability=declaration.name.availability,
            manifest_element=declaration.element,
            max_sdk_version=_copied(declaration.max_sdk_version.availability, declaration.max_sdk_version.value),
            catalog_status=status,
            description=_from_entry(entry, "description"),
            category=_from_entry(entry, "category"),
            protection_level=_from_entry(entry, "protection_level"),
            privacy_relevance=_from_entry(entry, "privacy_relevance"),
            documentation_reference=_from_entry(entry, "documentation_reference"),
            protection_level_reference=_from_entry(entry, "protection_level_reference"),
            catalog_version=self.catalog.version,
            source=declaration.source,
            source_reference=declaration.name.source_reference,
            detection_method=declaration.detection_method,
            evidence_type=declaration.evidence_type,
            runtime_grant=declaration.runtime_grant,
            runtime_use=declaration.runtime_use,
        )

    def _to_evidence(
        self,
        item: EnrichedPermission,
        *,
        target_id: uuid.UUID,
        scan_id: uuid.UUID | None,
        observed_at: datetime,
    ) -> EvidenceCreate:
        if item.evidence_type != DECLARED:
            raise PermissionEvidenceError(
                "Manifest permission evidence must stay DECLARED. "
                "A declaration is not recorded as OBSERVED access."
            )
        if item.runtime_grant != _NOT_ESTABLISHED or item.runtime_use != _NOT_ESTABLISHED:
            raise PermissionEvidenceError(
                "Runtime grant and runtime use must stay not_established."
            )
        name = item.permission_name
        if name is None or not name.strip():
            raise PermissionEvidenceError(
                "Permission name is blank, so declared evidence cannot be prepared."
            )
        record = EvidenceCreate(
            scan_id=scan_id,
            target_type=TargetType.MOBILE_APPLICATION,
            target_id=target_id,
            platform=Platform.ANDROID,
            evidence_category="android_permission",
            evidence_type=EvidenceType.DECLARED,
            title=_title(name),
            description=_description(item),
            observed_value={
                "permission_name": name,
                "manifest_element": item.manifest_element,
                "name_availability": item.name_availability,
                "catalog_status": item.catalog_status,
                "runtime_grant": item.runtime_grant,
                "runtime_use": item.runtime_use,
            },
            normalized_value=name,
            source=item.source,
            source_reference=item.source_reference,
            detection_method=item.detection_method,
            confidence=1.0,
            observed_at=observed_at,
            additional_metadata=_metadata(item),
        )
        if record.evidence_type != EvidenceType.DECLARED:
            raise PermissionEvidenceError("Prepared permission evidence changed away from DECLARED.")
        if _ORM_EVIDENCE_STATUS in record.model_dump_json():
            raise PermissionEvidenceError("Prepared evidence copied the permission ORM evidence_status default.")
        return record


def _copied(availability: str, value: str | int | None) -> CatalogValue:
    if availability == "present" and value is not None:
        return CatalogValue(availability="present", value=str(value))
    if availability == "unresolved" and isinstance(value, str):
        return CatalogValue(availability="unresolved", value=value)
    return CatalogValue(availability="absent", value=None)


def _from_entry(entry: PermissionCatalogEntry | None, field_name: str) -> CatalogValue:
    if entry is None:
        return CatalogValue(availability="absent", value=None)
    value = getattr(entry, field_name)
    if value is None or value == "":
        return CatalogValue(availability="absent", value=None)
    return CatalogValue(availability="present", value=str(value))


def _title(name: str) -> str:
    title = f"Declared permission: {name}"
    if len(title) <= 255:
        return title
    return title[:252] + "..."


def _description(item: EnrichedPermission) -> str:
    name = item.permission_name or ""
    if item.catalog_status != "matched":
        text = (
            f"The manifest declares {name}. "
            f"This name is not in Android permission catalog {item.catalog_version}. "
            "No description, category, or protection level is assigned. "
            "The declaration does not show that the permission was granted or used."
        )
    else:
        parts = [
            f"The manifest declares {name}.",
            f"Android permission catalog {item.catalog_version} describes it as: {item.description.value}",
        ]
        if item.protection_level.availability == "present":
            parts.append(f"The catalog records protection level {item.protection_level.value}.")
        else:
            parts.append("The catalog does not record a protection level for this entry.")
        if item.privacy_relevance.availability == "present":
            parts.append(item.privacy_relevance.value or "")
        parts.append("This is a manifest declaration. It does not show that the permission was granted or used.")
        text = " ".join(part for part in parts if part)
    return text[:4000]


def _metadata(item: EnrichedPermission) -> dict[str, object]:
    metadata: dict[str, object] = {
        "catalog_status": item.catalog_status,
        "catalog_version": item.catalog_version,
        "runtime_grant": item.runtime_grant,
        "runtime_use": item.runtime_use,
        "runtime_grant_evidence_type": _UNKNOWN_EVIDENCE,
        "runtime_use_evidence_type": _UNKNOWN_EVIDENCE,
        "manifest_evidence_type": DECLARED,
    }
    _put_if_present(metadata, "category", item.category)
    _put_if_present(metadata, "protection_level", item.protection_level)
    _put_if_present(metadata, "documentation_reference", item.documentation_reference)
    _put_if_present(metadata, "protection_level_reference", item.protection_level_reference)
    _put_if_present(metadata, "privacy_relevance", item.privacy_relevance)
    if item.max_sdk_version.availability != "absent":
        metadata["max_sdk_version"] = item.max_sdk_version.value
        metadata["max_sdk_version_availability"] = item.max_sdk_version.availability
    return metadata


def _put_if_present(metadata: dict[str, object], key: str, field: CatalogValue) -> None:
    if field.availability == "present":
        metadata[key] = field.value
