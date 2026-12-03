"""Typed manifest-extraction results.

These objects are the in-memory product of M4-T03. They are not database rows
and they are not evidence records yet. A later task can turn them into
``EvidenceCreate`` values without parsing an APK again.

Evidence types follow the existing PRIVACYLENS distinctions:

- ``OBSERVED`` — bytes the container gate hashed, or certificate bytes the
  parser actually returned.
- ``DECLARED`` — values copied from the manifest. A declaration is not a
  statement that the app did that thing at runtime.
- ``UNKNOWN`` — runtime grants, use, collection, and transmission. This task
  does not decide those.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

REQUIRED_ANDROGUARD_VERSION = "4.1.4"
PARSER_NAME = "androguard"
DEFAULT_TIMEOUT_SECONDS = 60.0
MAX_STDOUT_BYTES = 1_048_576
MAX_DECLARATIONS = 2_000
MAX_VALUE_CHARS = 2_048
MAX_INTENT_FILTERS = 100

OBSERVED = "OBSERVED"
DECLARED = "DECLARED"
UNKNOWN = "UNKNOWN"

CONTAINER_SOURCE = "apk_container_gate"
CONTAINER_METHOD = "apk_container_inspection"
MANIFEST_SOURCE = "androguard_manifest"
MANIFEST_METHOD = "androguard_4_1_4_manifest"
APP_NAME_METHOD = "androguard_get_app_name"
CERTIFICATE_SOURCE = "androguard_certificate"
CERTIFICATE_METHOD = "androguard_4_1_4_certificate_der"

NOT_ESTABLISHED_TOPICS = (
    "runtime_permission_grants",
    "permission_use",
    "personal_data_collection",
    "personal_data_transmission",
    "effective_exported_when_attribute_absent",
    "apk_signature_validity",
    "certificate_trust",
)

_MANIFEST_FIELDS = (
    "package_name",
    "version_name",
    "version_code",
    "min_sdk_version",
    "target_sdk_version",
    "max_sdk_version",
    "application_label",
    "resolved_application_name",
    "debuggable",
    "allow_backup",
    "uses_cleartext_traffic",
    "network_security_config",
)

_FIELD_REFERENCE = {
    "package_name": "AndroidManifest.xml#manifest/@package",
    "version_name": "AndroidManifest.xml#manifest/@android:versionName",
    "version_code": "AndroidManifest.xml#manifest/@android:versionCode",
    "min_sdk_version": "AndroidManifest.xml#uses-sdk/@android:minSdkVersion",
    "target_sdk_version": "AndroidManifest.xml#uses-sdk/@android:targetSdkVersion",
    "max_sdk_version": "AndroidManifest.xml#uses-sdk/@android:maxSdkVersion",
    "application_label": "AndroidManifest.xml#application/@android:label",
    "resolved_application_name": "AndroidManifest.xml#application/@android:label",
    "debuggable": "AndroidManifest.xml#application/@android:debuggable",
    "allow_backup": "AndroidManifest.xml#application/@android:allowBackup",
    "uses_cleartext_traffic": "AndroidManifest.xml#application/@android:usesCleartextTraffic",
    "network_security_config": "AndroidManifest.xml#application/@android:networkSecurityConfig",
}

_COMPONENT_TYPES = ("activity", "activity-alias", "service", "receiver", "provider")
_COMMON_ATTRIBUTES = ("exported", "permission", "enabled")
_PROVIDER_ATTRIBUTES = ("authorities", "grantUriPermissions", "readPermission", "writePermission")
_DATA_ATTRIBUTES = ("scheme", "host", "port", "path", "pathPattern", "pathPrefix", "mimeType")
_PERMISSION_ELEMENTS = ("uses-permission", "uses-permission-sdk-23")
_SIGNATURE_SCHEMES = ("v1", "v2", "v3", "v3.1")
_SCHEME_REFERENCE = {
    "v1": "JAR signature (v1)",
    "v2": "APK Signing Block v2",
    "v3": "APK Signing Block v3",
    "v3.1": "APK Signing Block v3.1",
}

_WORKER_WARNING_CODES = {
    "multiple_application_elements",
    "signature_block_unreadable",
    "signature_certificate_unavailable",
    "certificate_der_unreadable",
}


class WorkerPayloadError(ValueError):
    """The child JSON is not a result this version can accept."""

    def __init__(self, error_code: str = "parser_failed") -> None:
        super().__init__(error_code)
        self.error_code = error_code


@dataclass(frozen=True)
class ExtractedValue:
    """One manifest or container value, with its availability kept separate."""

    availability: str
    value: str | int | None
    evidence_type: str
    source: str
    source_reference: str
    detection_method: str


@dataclass(frozen=True)
class PermissionDeclaration:
    """A uses-permission entry copied from the manifest.

    ``runtime_grant`` and ``runtime_use`` stay ``not_established``. The
    manifest does not say the permission was granted or called.
    """

    element: str
    name: ExtractedValue
    max_sdk_version: ExtractedValue
    evidence_type: str
    runtime_grant: str
    runtime_use: str
    source: str
    source_reference: str
    detection_method: str


@dataclass(frozen=True)
class IntentFilterDeclaration:
    actions: tuple[ExtractedValue, ...]
    categories: tuple[ExtractedValue, ...]
    data: tuple[dict[str, ExtractedValue], ...]
    evidence_type: str
    source: str
    source_reference: str
    detection_method: str


@dataclass(frozen=True)
class ComponentDeclaration:
    """One activity, alias, service, receiver, or provider.

    ``exported`` is the raw attribute. When the attribute is absent, this
    object does not fill in Android's platform default.
    """

    component_type: str
    name: ExtractedValue
    attributes: dict[str, ExtractedValue]
    intent_filters: tuple[IntentFilterDeclaration, ...]
    evidence_type: str
    source: str
    source_reference: str
    detection_method: str


@dataclass(frozen=True)
class CertificateMetadata:
    """A certificate the parser returned from a signature block.

    ``trust`` is always ``not_assessed``. ``pkcs7_checked_against_signature_file``
    is true only when the bytes came from Androguard's v1 helper, which checks
    the PKCS#7 signature against the ``.SF`` file before returning the
    certificate. That check is not a verdict that the APK signature is valid.
    """

    schemes: tuple[str, ...]
    subject: str
    issuer: str
    serial_number: str
    not_valid_before: str
    not_valid_after: str
    sha256_fingerprint: str
    signature_algorithm: str | None
    pkcs7_checked_against_signature_file: bool
    evidence_type: str
    source: str
    source_reference: str
    detection_method: str
    trust: str


@dataclass(frozen=True)
class ExtractionWarning:
    code: str
    message: str


@dataclass(frozen=True)
class ParserExecution:
    status: str
    parser: str
    parser_version: str
    isolation: str
    timeout_seconds: float
    memory_limit: str


@dataclass(frozen=True)
class NotEstablished:
    evidence_type: str
    topics: tuple[str, ...]


@dataclass(frozen=True)
class ApkManifestExtraction:
    """Successful parse. Failures are raised; they are not a partial result."""

    parser: ParserExecution
    file_size: ExtractedValue
    sha256: ExtractedValue
    package_name: ExtractedValue
    version_name: ExtractedValue
    version_code: ExtractedValue
    min_sdk_version: ExtractedValue
    target_sdk_version: ExtractedValue
    max_sdk_version: ExtractedValue
    application_label: ExtractedValue
    resolved_application_name: ExtractedValue
    debuggable: ExtractedValue
    allow_backup: ExtractedValue
    uses_cleartext_traffic: ExtractedValue
    network_security_config: ExtractedValue
    permissions: tuple[PermissionDeclaration, ...]
    components: tuple[ComponentDeclaration, ...]
    certificates: tuple[CertificateMetadata, ...]
    certificate_status: str
    signature_blocks_present: tuple[str, ...]
    apk_signature_verification: str
    certificate_trust: str
    warnings: tuple[ExtractionWarning, ...]
    not_established: NotEstablished

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _declared(value: object, *, source_reference: str, detection_method: str = MANIFEST_METHOD) -> ExtractedValue:
    availability, normalized = _availability(value)
    return ExtractedValue(
        availability=availability,
        value=normalized,
        evidence_type=DECLARED,
        source=MANIFEST_SOURCE,
        source_reference=source_reference,
        detection_method=detection_method,
    )


def _availability(value: object) -> tuple[str, str | None]:
    if value is None:
        return "absent", None
    if not isinstance(value, str):
        raise WorkerPayloadError()
    if len(value) > MAX_VALUE_CHARS:
        raise WorkerPayloadError("manifest_limit_exceeded")
    if value == "":
        return "absent", None
    if value.startswith("@") or value.startswith("?"):
        return "unresolved", value
    return "present", value


def _warning_message(code: str, scheme: str | None) -> str:
    if code == "multiple_application_elements":
        return "More than one application element was declared. Only the first was read."
    if code == "signature_block_unreadable":
        if scheme:
            return f"The {scheme} signature block could not be read."
        return "A signature block could not be read."
    if code == "signature_certificate_unavailable":
        if scheme:
            return f"A {scheme} signature block was present, but no certificate could be extracted from it."
        return "A signature block was present, but no certificate could be extracted."
    if code == "certificate_der_unreadable":
        if scheme:
            return f"A {scheme} certificate encoding could not be read."
        return "A certificate encoding could not be read."
    if code == "apk_signature_verification_not_performed":
        return (
            "APK signature verification was not performed. "
            "A certificate in this result is not a verdict that the signature is valid."
        )
    if code == "certificate_trust_not_assessed":
        return "Certificate trust was not assessed."
    if code == "unresolved_resource_reference":
        return "A manifest value is a resource reference and was not resolved."
    if code == "memory_limit_unsupported":
        return "This operating system does not support the parser address-space limit. The time limit still applies."
    raise WorkerPayloadError()


def _worker_warnings(raw: object) -> list[ExtractionWarning]:
    if not isinstance(raw, list):
        raise WorkerPayloadError()
    warnings: list[ExtractionWarning] = []
    seen: set[tuple[str, str | None]] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise WorkerPayloadError()
        code = item.get("code")
        scheme = item.get("scheme")
        if code not in _WORKER_WARNING_CODES:
            raise WorkerPayloadError()
        if scheme is not None and scheme not in _SIGNATURE_SCHEMES:
            raise WorkerPayloadError()
        key = (code, scheme)
        if key in seen:
            continue
        seen.add(key)
        warnings.append(ExtractionWarning(code=code, message=_warning_message(code, scheme)))
    return warnings


def _declared_list(raw: object, *, source_reference: str) -> tuple[ExtractedValue, ...]:
    if not isinstance(raw, list) or len(raw) > MAX_INTENT_FILTERS:
        code = "manifest_limit_exceeded" if isinstance(raw, list) else "parser_failed"
        raise WorkerPayloadError(code)
    values: list[ExtractedValue] = []
    for item in raw:
        parsed = _declared(item, source_reference=source_reference)
        if parsed.availability == "absent":
            raise WorkerPayloadError()
        values.append(parsed)
    return tuple(values)


def _component_reference(component_type: str) -> str:
    return f"AndroidManifest.xml#{component_type}"


def build_extraction(
    payload: dict[str, Any],
    *,
    size_bytes: int,
    sha256: str,
    timeout_seconds: float,
) -> ApkManifestExtraction:
    """Turn child JSON plus container facts into the public result.

    The child is not trusted to choose evidence types. File size and hash come
    from the container gate. Manifest strings are classified here.
    """
    if payload.get("parser") != PARSER_NAME or payload.get("parser_version") != REQUIRED_ANDROGUARD_VERSION:
        raise WorkerPayloadError("parser_version_mismatch")
    memory_limit = payload.get("memory_limit")
    if memory_limit not in {"unsupported", "rlimit_as_512mib"}:
        raise WorkerPayloadError()

    fields = payload.get("fields")
    if not isinstance(fields, dict) or set(fields) != set(_MANIFEST_FIELDS):
        raise WorkerPayloadError()
    classified = {
        name: _declared(
            fields[name],
            source_reference=_FIELD_REFERENCE[name],
            detection_method=APP_NAME_METHOD if name == "resolved_application_name" else MANIFEST_METHOD,
        )
        for name in _MANIFEST_FIELDS
    }
    label = classified["application_label"]
    resolved = classified["resolved_application_name"]
    if label.availability == "absent" and resolved.availability == "present":
        classified["resolved_application_name"] = ExtractedValue(
            availability=resolved.availability,
            value=resolved.value,
            evidence_type=DECLARED,
            source=MANIFEST_SOURCE,
            source_reference="AndroidManifest.xml#activity/@android:label",
            detection_method=APP_NAME_METHOD,
        )

    permissions = _permissions(payload.get("permissions"))
    components = _components(payload.get("components"))
    certificates = _certificates(payload.get("certificates"))
    certificate_status = payload.get("certificate_status")
    if certificate_status not in {"present", "unavailable"}:
        raise WorkerPayloadError()
    if certificate_status == "present" and not certificates:
        raise WorkerPayloadError()
    if certificate_status == "unavailable" and certificates:
        raise WorkerPayloadError()

    blocks = payload.get("signature_blocks_present")
    if not isinstance(blocks, list) or len(blocks) > len(_SIGNATURE_SCHEMES):
        raise WorkerPayloadError()
    signature_blocks: list[str] = []
    for scheme in blocks:
        if scheme not in _SIGNATURE_SCHEMES or scheme in signature_blocks:
            raise WorkerPayloadError()
        signature_blocks.append(scheme)

    warnings = _worker_warnings(payload.get("warnings"))
    if any(value.availability == "unresolved" for value in classified.values()):
        warnings.append(
            ExtractionWarning(
                code="unresolved_resource_reference",
                message=_warning_message("unresolved_resource_reference", None),
            )
        )
    for component in components:
        if any(item.availability == "unresolved" for item in component.attributes.values()):
            _append_unique(warnings, "unresolved_resource_reference")
        if component.name.availability == "unresolved":
            _append_unique(warnings, "unresolved_resource_reference")
    if memory_limit == "unsupported":
        warnings.append(
            ExtractionWarning(
                code="memory_limit_unsupported",
                message=_warning_message("memory_limit_unsupported", None),
            )
        )
    warnings.append(
        ExtractionWarning(
            code="apk_signature_verification_not_performed",
            message=_warning_message("apk_signature_verification_not_performed", None),
        )
    )
    warnings.append(
        ExtractionWarning(
            code="certificate_trust_not_assessed",
            message=_warning_message("certificate_trust_not_assessed", None),
        )
    )

    return ApkManifestExtraction(
        parser=ParserExecution(
            status="completed",
            parser=PARSER_NAME,
            parser_version=REQUIRED_ANDROGUARD_VERSION,
            isolation="child_process",
            timeout_seconds=timeout_seconds,
            memory_limit=memory_limit,
        ),
        file_size=ExtractedValue(
            availability="present",
            value=size_bytes,
            evidence_type=OBSERVED,
            source=CONTAINER_SOURCE,
            source_reference="apk-bytes",
            detection_method=CONTAINER_METHOD,
        ),
        sha256=ExtractedValue(
            availability="present",
            value=sha256,
            evidence_type=OBSERVED,
            source=CONTAINER_SOURCE,
            source_reference="apk-bytes",
            detection_method=CONTAINER_METHOD,
        ),
        package_name=classified["package_name"],
        version_name=classified["version_name"],
        version_code=classified["version_code"],
        min_sdk_version=classified["min_sdk_version"],
        target_sdk_version=classified["target_sdk_version"],
        max_sdk_version=classified["max_sdk_version"],
        application_label=classified["application_label"],
        resolved_application_name=classified["resolved_application_name"],
        debuggable=classified["debuggable"],
        allow_backup=classified["allow_backup"],
        uses_cleartext_traffic=classified["uses_cleartext_traffic"],
        network_security_config=classified["network_security_config"],
        permissions=permissions,
        components=components,
        certificates=certificates,
        certificate_status=certificate_status,
        signature_blocks_present=tuple(signature_blocks),
        apk_signature_verification="not_performed",
        certificate_trust="not_assessed",
        warnings=tuple(warnings),
        not_established=NotEstablished(evidence_type=UNKNOWN, topics=NOT_ESTABLISHED_TOPICS),
    )


def _append_unique(warnings: list[ExtractionWarning], code: str) -> None:
    if any(item.code == code for item in warnings):
        return
    warnings.append(ExtractionWarning(code=code, message=_warning_message(code, None)))


def _permissions(raw: object) -> tuple[PermissionDeclaration, ...]:
    if not isinstance(raw, list) or len(raw) > MAX_DECLARATIONS:
        raise WorkerPayloadError("manifest_limit_exceeded" if isinstance(raw, list) else "parser_failed")
    declarations: list[PermissionDeclaration] = []
    for item in raw:
        if not isinstance(item, dict):
            raise WorkerPayloadError()
        element = item.get("element")
        if element not in _PERMISSION_ELEMENTS:
            raise WorkerPayloadError()
        reference = f"AndroidManifest.xml#{element}"
        declarations.append(
            PermissionDeclaration(
                element=element,
                name=_declared(item.get("name"), source_reference=reference + "/@android:name"),
                max_sdk_version=_declared(
                    item.get("max_sdk_version"),
                    source_reference=reference + "/@android:maxSdkVersion",
                ),
                evidence_type=DECLARED,
                runtime_grant="not_established",
                runtime_use="not_established",
                source=MANIFEST_SOURCE,
                source_reference=reference,
                detection_method=MANIFEST_METHOD,
            )
        )
    return tuple(declarations)


def _components(raw: object) -> tuple[ComponentDeclaration, ...]:
    if not isinstance(raw, list) or len(raw) > MAX_DECLARATIONS:
        raise WorkerPayloadError("manifest_limit_exceeded" if isinstance(raw, list) else "parser_failed")
    declarations: list[ComponentDeclaration] = []
    for item in raw:
        if not isinstance(item, dict):
            raise WorkerPayloadError()
        component_type = item.get("component_type")
        if component_type not in _COMPONENT_TYPES:
            raise WorkerPayloadError()
        reference = _component_reference(component_type)
        attributes = item.get("attributes")
        if not isinstance(attributes, dict):
            raise WorkerPayloadError()
        expected = list(_COMMON_ATTRIBUTES)
        if component_type == "provider":
            expected.extend(_PROVIDER_ATTRIBUTES)
        if set(attributes) != set(expected):
            raise WorkerPayloadError()
        parsed_attributes = {
            name: _declared(attributes[name], source_reference=f"{reference}/@android:{name}")
            for name in expected
        }
        filters_raw = item.get("intent_filters")
        if not isinstance(filters_raw, list) or len(filters_raw) > MAX_INTENT_FILTERS:
            raise WorkerPayloadError("manifest_limit_exceeded" if isinstance(filters_raw, list) else "parser_failed")
        filters: list[IntentFilterDeclaration] = []
        for intent_filter in filters_raw:
            if not isinstance(intent_filter, dict):
                raise WorkerPayloadError()
            data_raw = intent_filter.get("data")
            if not isinstance(data_raw, list) or len(data_raw) > MAX_INTENT_FILTERS:
                raise WorkerPayloadError()
            data: list[dict[str, ExtractedValue]] = []
            for entry in data_raw:
                if not isinstance(entry, dict) or not entry:
                    raise WorkerPayloadError()
                parsed_entry: dict[str, ExtractedValue] = {}
                for name, value in entry.items():
                    if name not in _DATA_ATTRIBUTES:
                        raise WorkerPayloadError()
                    parsed_entry[name] = _declared(
                        value,
                        source_reference=f"{reference}/intent-filter/data/@android:{name}",
                    )
                data.append(parsed_entry)
            filter_reference = f"{reference}/intent-filter"
            filters.append(
                IntentFilterDeclaration(
                    actions=_declared_list(
                        intent_filter.get("actions"),
                        source_reference=filter_reference + "/action/@android:name",
                    ),
                    categories=_declared_list(
                        intent_filter.get("categories"),
                        source_reference=filter_reference + "/category/@android:name",
                    ),
                    data=tuple(data),
                    evidence_type=DECLARED,
                    source=MANIFEST_SOURCE,
                    source_reference=f"{reference}/intent-filter",
                    detection_method=MANIFEST_METHOD,
                )
            )
        declarations.append(
            ComponentDeclaration(
                component_type=component_type,
                name=_declared(item.get("name"), source_reference=f"{reference}/@android:name"),
                attributes=parsed_attributes,
                intent_filters=tuple(filters),
                evidence_type=DECLARED,
                source=MANIFEST_SOURCE,
                source_reference=reference,
                detection_method=MANIFEST_METHOD,
            )
        )
    return tuple(declarations)


def _certificates(raw: object) -> tuple[CertificateMetadata, ...]:
    if not isinstance(raw, list) or len(raw) > 32:
        raise WorkerPayloadError()
    records: list[CertificateMetadata] = []
    fingerprints: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise WorkerPayloadError()
        schemes = item.get("schemes")
        if not isinstance(schemes, list) or not schemes or len(schemes) > len(_SIGNATURE_SCHEMES):
            raise WorkerPayloadError()
        ordered: list[str] = []
        for scheme in schemes:
            if scheme not in _SIGNATURE_SCHEMES or scheme in ordered:
                raise WorkerPayloadError()
            ordered.append(scheme)
        fingerprint = item.get("sha256_fingerprint")
        if not isinstance(fingerprint, str) or len(fingerprint) != 64:
            raise WorkerPayloadError()
        try:
            int(fingerprint, 16)
        except ValueError:
            raise WorkerPayloadError() from None
        if fingerprint in fingerprints:
            raise WorkerPayloadError()
        fingerprints.add(fingerprint)
        subject = _present_text(item.get("subject"))
        issuer = _present_text(item.get("issuer"))
        serial = _present_text(item.get("serial_number"))
        if not serial.isdigit():
            raise WorkerPayloadError()
        not_before = _present_text(item.get("not_valid_before"))
        not_after = _present_text(item.get("not_valid_after"))
        algorithm = item.get("signature_algorithm")
        if algorithm is not None:
            algorithm = _present_text(algorithm)
        records.append(
            CertificateMetadata(
                schemes=tuple(ordered),
                subject=subject,
                issuer=issuer,
                serial_number=serial,
                not_valid_before=not_before,
                not_valid_after=not_after,
                sha256_fingerprint=fingerprint,
                signature_algorithm=algorithm,
                pkcs7_checked_against_signature_file="v1" in ordered,
                evidence_type=OBSERVED,
                source=CERTIFICATE_SOURCE,
                source_reference="; ".join(_SCHEME_REFERENCE[scheme] for scheme in ordered),
                detection_method=CERTIFICATE_METHOD,
                trust="not_assessed",
            )
        )
    return tuple(records)


def _present_text(value: object) -> str:
    if not isinstance(value, str) or value == "" or len(value) > MAX_VALUE_CHARS:
        raise WorkerPayloadError()
    return value
