"""APK container gate, manifest extraction, permission evidence, and SDK indicators.

M4-T02 validates the ZIP container. M4-T03 reads the manifest and certificate
metadata from the temporary file while that gate is open. M4-T04 attaches
catalog text to declared permissions. M4-T05 lists DEX class descriptors in
the same child process and matches them to a separate SDK catalog. None of
these steps score privacy or write to the database.
"""

from app.apk.exceptions import (
    ApkAnalysisError,
    ApkContainerError,
    ApkContainerRejected,
    ApkManifestUnreadable,
    ApkParseTimeout,
    ApkParserFailed,
    ApkParserVersionMismatch,
)
from app.apk.dex import DexInspection, DexInspectionLimits
from app.apk.extract import ApkManifestExtractor, extract_manifest, inspect_apk_dex
from app.apk.extraction import ApkManifestExtraction
from app.apk.gate import ApkContainerGate
from app.apk.models import ApkContainerLimits, ApkContainerValidation
from app.apk.permission_catalog import ANDROID_PERMISSION_CATALOG, PermissionCatalog
from app.apk.permission_service import AndroidPermissionService, EnrichedPermission
from app.apk.sdk_catalog import ANDROID_SDK_CATALOG, SdkCatalog
from app.apk.sdk_service import AndroidSdkService, SdkDetection, SdkMatch

__all__ = [
    "ApkAnalysisError",
    "ApkContainerError",
    "ApkContainerGate",
    "ApkContainerLimits",
    "ApkContainerRejected",
    "ApkContainerValidation",
    "ApkManifestExtraction",
    "ApkManifestExtractor",
    "ApkManifestUnreadable",
    "ApkParseTimeout",
    "ApkParserFailed",
    "ApkParserVersionMismatch",
    "ANDROID_PERMISSION_CATALOG",
    "ANDROID_SDK_CATALOG",
    "AndroidPermissionService",
    "AndroidSdkService",
    "DexInspection",
    "DexInspectionLimits",
    "EnrichedPermission",
    "PermissionCatalog",
    "SdkCatalog",
    "SdkDetection",
    "SdkMatch",
    "extract_manifest",
    "inspect_apk_dex",
]
