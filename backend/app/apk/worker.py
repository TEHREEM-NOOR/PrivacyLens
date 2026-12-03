"""Child-process manifest and DEX reader for Androguard 4.1.4.

The parent starts this module with ``python -m app.apk.worker <temp-path>``.
The path is the gate's temporary archive and is valid only while that gate is
still open. This module prints one JSON object to stdout and does not print
tracebacks. Androguard is imported here, not in the parent process.

DEX reading lists class descriptors from root ``classes*.dex`` entries. It
does not decompile methods, scan string pools, or open nested archives.
A DEX failure stays inside the ``dex`` object so the manifest result remains.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from typing import Any

from app.apk.dex import (
    CLASS_DESCRIPTOR,
    DEX_FILE_NAME,
    MAX_DESCRIPTOR_CHARS,
    limits_payload,
    read_dex_limits_from_env,
)
from app.apk.extraction import (
    MAX_DECLARATIONS,
    MAX_INTENT_FILTERS,
    MAX_VALUE_CHARS,
    REQUIRED_ANDROGUARD_VERSION,
)

_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
_COMMON_ATTRIBUTES = ("exported", "permission", "enabled")
_PROVIDER_ATTRIBUTES = ("authorities", "grantUriPermissions", "readPermission", "writePermission")
_DATA_ATTRIBUTES = ("scheme", "host", "port", "path", "pathPattern", "pathPrefix", "mimeType")
_ADDRESS_SPACE_BYTES = 512 * 1024 * 1024


class _ManifestUnreadable(Exception):
    pass


class _LimitExceeded(Exception):
    pass


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv if argv is None else argv)
    if len(arguments) != 2:
        return _emit({"ok": False, "error_code": "parser_failed"})
    memory_limit = _limit_address_space()
    try:
        version = _load_parser()
        if version != REQUIRED_ANDROGUARD_VERSION:
            return _emit({"ok": False, "error_code": "parser_version_mismatch"})
        payload = _parse(arguments[1])
    except _ManifestUnreadable:
        return _emit({"ok": False, "error_code": "malformed_manifest"})
    except _LimitExceeded:
        return _emit({"ok": False, "error_code": "manifest_limit_exceeded"})
    except Exception:
        return _emit({"ok": False, "error_code": "parser_failed"})
    payload["ok"] = True
    payload["parser"] = "androguard"
    payload["parser_version"] = version
    payload["memory_limit"] = memory_limit
    return _emit(payload)


def _limit_address_space() -> str:
    """Cap the child address space where the host provides ``RLIMIT_AS``.

    Windows does not implement this limit. The parent still enforces the
    60-second timeout, and the container gate has already bounded the file.
    """
    try:
        import resource
    except ImportError:
        return "unsupported"
    try:
        resource.setrlimit(resource.RLIMIT_AS, (_ADDRESS_SPACE_BYTES, _ADDRESS_SPACE_BYTES))
    except (OSError, ValueError, AttributeError):
        return "unsupported"
    return "rlimit_as_512mib"


def _quiet_parser_logs() -> None:
    from loguru import logger

    logger.remove()
    logger.add(lambda _message: None, level="ERROR")


def _load_parser() -> str:
    import importlib.metadata

    _quiet_parser_logs()
    return importlib.metadata.version("androguard")


def _parse(path: str) -> dict[str, Any]:
    from androguard.core.apk import APK

    _quiet_parser_logs()
    try:
        apk = APK(path)
    except Exception:
        raise _ManifestUnreadable from None
    if not apk.is_valid_APK():
        raise _ManifestUnreadable
    root = apk.get_android_manifest_xml()
    if root is None or _local(root.tag) != "manifest":
        raise _ManifestUnreadable
    try:
        return _extract(apk, root)
    except _LimitExceeded:
        raise
    except Exception:
        raise RuntimeError from None


def _extract(apk: Any, root: Any) -> dict[str, Any]:
    warnings: list[dict[str, str]] = []
    fields = {
        "package_name": apk.get_attribute_value("manifest", "package"),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk_version": apk.get_min_sdk_version(),
        "target_sdk_version": apk.get_target_sdk_version(),
        "max_sdk_version": apk.get_max_sdk_version(),
        "application_label": apk.get_attribute_value("application", "label"),
        "resolved_application_name": _resolved_name(apk),
        "debuggable": apk.get_attribute_value("application", "debuggable"),
        "allow_backup": apk.get_attribute_value("application", "allowBackup"),
        "uses_cleartext_traffic": apk.get_attribute_value("application", "usesCleartextTraffic"),
        "network_security_config": apk.get_attribute_value("application", "networkSecurityConfig"),
    }
    _check_values(fields.values())
    permissions = _permissions(apk, root)
    components = _components(apk, root, warnings)
    blocks = _signature_blocks(apk, warnings)
    certificates, yielded = _certificates(apk, warnings)
    for scheme in blocks:
        if scheme not in yielded:
            _warn(warnings, "signature_certificate_unavailable", scheme)
    return {
        "fields": {name: _text(value) for name, value in fields.items()},
        "permissions": permissions,
        "components": components,
        "certificates": certificates,
        "certificate_status": "present" if certificates else "unavailable",
        "signature_blocks_present": blocks,
        "warnings": warnings,
        "dex": _inspect_dex(apk),
    }


def _resolved_name(apk: Any) -> str | None:
    name = apk.get_app_name()
    if name is None or name == "":
        return None
    return name


def _permissions(apk: Any, root: Any) -> list[dict[str, str | None]]:
    found: list[dict[str, str | None]] = []
    for element in ("uses-permission", "uses-permission-sdk-23"):
        for tag in root.findall(".//" + element):
            if len(found) >= MAX_DECLARATIONS:
                raise _LimitExceeded
            name = _text(apk.get_value_from_tag(tag, "name"))
            max_sdk = _text(apk.get_value_from_tag(tag, "maxSdkVersion"))
            _check_values((name, max_sdk))
            found.append({"element": element, "name": name, "max_sdk_version": max_sdk})
    return found


def _components(apk: Any, root: Any, warnings: list[dict[str, str]]) -> list[dict[str, Any]]:
    applications = [child for child in root if _local(child.tag) == "application"]
    if len(applications) > 1:
        _warn(warnings, "multiple_application_elements")
    if not applications:
        return []
    components: list[dict[str, Any]] = []
    for child in applications[0]:
        kind = _local(child.tag)
        if kind not in _COMPONENT_TAGS:
            continue
        if len(components) >= MAX_DECLARATIONS:
            raise _LimitExceeded
        attribute_names = list(_COMMON_ATTRIBUTES)
        if kind == "provider":
            attribute_names.extend(_PROVIDER_ATTRIBUTES)
        attributes: dict[str, str | None] = {}
        for name in attribute_names:
            value = _text(apk.get_value_from_tag(child, name))
            _check_values((value,))
            attributes[name] = value
        name = _text(apk.get_value_from_tag(child, "name"))
        _check_values((name,))
        components.append(
            {
                "component_type": kind,
                "name": name,
                "attributes": attributes,
                "intent_filters": _intent_filters(apk, child),
            }
        )
    return components


def _intent_filters(apk: Any, component: Any) -> list[dict[str, Any]]:
    filters: list[dict[str, Any]] = []
    for intent_filter in component.findall("intent-filter"):
        if len(filters) >= MAX_INTENT_FILTERS:
            raise _LimitExceeded
        actions = _named_children(apk, intent_filter, "action")
        categories = _named_children(apk, intent_filter, "category")
        data: list[dict[str, str]] = []
        for item in intent_filter.findall("data"):
            if len(data) >= MAX_INTENT_FILTERS:
                raise _LimitExceeded
            entry: dict[str, str] = {}
            for attribute in _DATA_ATTRIBUTES:
                value = _text(apk.get_value_from_tag(item, attribute))
                if value:
                    _check_values((value,))
                    entry[attribute] = value
            if entry:
                data.append(entry)
        filters.append({"actions": actions, "categories": categories, "data": data})
    return filters


def _named_children(apk: Any, parent: Any, tag_name: str) -> list[str]:
    names: list[str] = []
    for tag in parent.findall(tag_name):
        if len(names) >= MAX_INTENT_FILTERS:
            raise _LimitExceeded
        value = _text(apk.get_value_from_tag(tag, "name"))
        if not value:
            continue
        _check_values((value,))
        names.append(value)
    return names


def _signature_blocks(apk: Any, warnings: list[dict[str, str]]) -> list[str]:
    checks = (
        ("v1", apk.is_signed_v1),
        ("v2", apk.is_signed_v2),
        ("v3", apk.is_signed_v3),
        ("v3.1", apk.is_signed_v31),
    )
    present: list[str] = []
    for scheme, method in checks:
        try:
            found = bool(method())
        except Exception:
            _warn(warnings, "signature_block_unreadable", scheme)
            continue
        if found:
            present.append(scheme)
    return present


def _certificates(apk: Any, warnings: list[dict[str, str]]) -> tuple[list[dict[str, Any]], set[str]]:
    from androguard.util import get_certificate_name_string
    from asn1crypto import x509

    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    yielded: set[str] = set()

    def add(scheme: str, der: bytes | None) -> None:
        if not der:
            return
        try:
            certificate = x509.Certificate.load(der)
            subject = get_certificate_name_string(certificate.subject)
            issuer = get_certificate_name_string(certificate.issuer)
            serial = str(int(certificate.serial_number))
            not_before = _iso(certificate.not_valid_before)
            not_after = _iso(certificate.not_valid_after)
            algorithm = None if certificate.signature_algo is None else str(certificate.signature_algo)
        except Exception:
            _warn(warnings, "certificate_der_unreadable", scheme)
            return
        _check_values((subject, issuer, serial, not_before, not_after, algorithm))
        fingerprint = hashlib.sha256(bytes(der)).hexdigest()
        yielded.add(scheme)
        existing = grouped.get(fingerprint)
        if existing is None:
            grouped[fingerprint] = {
                "schemes": [scheme],
                "subject": subject,
                "issuer": issuer,
                "serial_number": serial,
                "not_valid_before": not_before,
                "not_valid_after": not_after,
                "sha256_fingerprint": fingerprint,
                "signature_algorithm": algorithm,
            }
            order.append(fingerprint)
        elif scheme not in existing["schemes"]:
            existing["schemes"].append(scheme)

    try:
        names = list(apk.get_signature_names())
    except Exception:
        _warn(warnings, "signature_block_unreadable", "v1")
        names = []
    for filename in names:
        try:
            add("v1", apk.get_certificate_der(filename))
        except Exception:
            _warn(warnings, "certificate_der_unreadable", "v1")
    for scheme, method in (
        ("v2", apk.get_certificates_der_v2),
        ("v3", apk.get_certificates_der_v3),
        ("v3.1", apk.get_certificates_der_v31),
    ):
        try:
            encoded = list(method())
        except Exception:
            _warn(warnings, "signature_block_unreadable", scheme)
            continue
        for der in encoded:
            add(scheme, der)
    return [grouped[fingerprint] for fingerprint in order], yielded


def _iso(value: object) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    return str(value)


def _text(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RuntimeError
    return value


def _check_values(values: object) -> None:
    for value in values:
        if isinstance(value, str) and len(value) > MAX_VALUE_CHARS:
            raise _LimitExceeded


def _warn(warnings: list[dict[str, str]], code: str, scheme: str | None = None) -> None:
    item = {"code": code}
    if scheme is not None:
        item["scheme"] = scheme
    if item not in warnings:
        warnings.append(item)


def _local(tag: str) -> str:
    if tag.startswith("{") and "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _inspect_dex(apk: Any) -> dict[str, Any]:
    started = time.monotonic()
    try:
        _quiet_parser_logs()
        return _walk_dex(apk, started)
    except Exception:
        return _dex_payload(status="failed", started=started, warnings=["dex_inspection_failed"])


def _walk_dex(apk: Any, started: float) -> dict[str, Any]:
    from androguard.core.dex import DEX

    limits = read_dex_limits_from_env()
    names = [
        name
        for name in list(apk.get_dex_names())
        if isinstance(name, str) and DEX_FILE_NAME.fullmatch(name) is not None
    ]
    names.sort(key=_dex_sort_key)
    selected = names[: limits.max_dex_files]
    reasons: list[str] = []
    if len(names) > len(selected):
        reasons.append("dex_file_limit")
    inspected: list[str] = []
    unreadable: list[str] = []
    descriptors: list[str] = []
    output_bytes = 0
    for name in selected:
        if _walk_expired(started, limits.max_walk_seconds):
            _remember(reasons, "analysis_duration")
            break
        try:
            raw = apk.get_file(name)
            if not isinstance(raw, (bytes, bytearray)) or not raw:
                raise ValueError
            class_names = DEX(bytes(raw)).get_classes_names()
        except Exception:
            unreadable.append(name)
            continue
        inspected.append(name)
        if not isinstance(class_names, list):
            continue
        stop = False
        for descriptor in class_names:
            if _walk_expired(started, limits.max_walk_seconds):
                _remember(reasons, "analysis_duration")
                stop = True
                break
            if len(descriptors) >= limits.max_classes:
                _remember(reasons, "class_limit")
                stop = True
                break
            if (
                not isinstance(descriptor, str)
                or len(descriptor) > MAX_DESCRIPTOR_CHARS
                or CLASS_DESCRIPTOR.fullmatch(descriptor) is None
            ):
                continue
            encoded = len(descriptor.encode("utf-8"))
            if output_bytes + encoded > limits.max_output_bytes:
                _remember(reasons, "output_size")
                stop = True
                break
            descriptors.append(descriptor)
            output_bytes += encoded
        if stop:
            break
    warnings = ["dex_unreadable"] if unreadable else []
    for reason in reasons:
        _remember(warnings, reason)
    status = _dex_status(names, inspected, unreadable, reasons)
    return _dex_payload(
        status=status,
        started=started,
        limits=limits,
        discovered=len(names),
        inspected=inspected,
        unreadable=unreadable,
        descriptors=descriptors,
        reasons=reasons,
        warnings=warnings,
    )


def _dex_status(
    discovered: list[str],
    inspected: list[str],
    unreadable: list[str],
    reasons: list[str],
) -> str:
    if not discovered:
        return "not_available"
    stopped_early = any(reason in {"analysis_duration", "class_limit", "output_size"} for reason in reasons)
    if not inspected and unreadable and not stopped_early:
        if "dex_file_limit" in reasons or "analysis_duration" in reasons:
            return "partial"
        return "failed"
    if reasons or unreadable:
        return "partial"
    return "completed"


def _dex_payload(
    *,
    status: str,
    started: float,
    limits: Any = None,
    discovered: int = 0,
    inspected: list[str] | None = None,
    unreadable: list[str] | None = None,
    descriptors: list[str] | None = None,
    reasons: list[str] | None = None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    if limits is None:
        limits = read_dex_limits_from_env()
    coverage = {
        "completed": "complete",
        "partial": "partial",
        "failed": "failed",
        "not_available": "not_available",
    }[status]
    elapsed = max(0.0, time.monotonic() - started)
    return {
        "status": status,
        "coverage": coverage,
        "dex_files_discovered": discovered,
        "dex_files_inspected": inspected or [],
        "dex_files_unreadable": unreadable or [],
        "classes_examined": len(descriptors or []),
        "class_descriptors": descriptors or [],
        "duration_seconds": round(elapsed, 6),
        "limit_reasons": reasons or [],
        "warnings": warnings or [],
        "limits": limits_payload(limits),
    }


def _dex_sort_key(name: str) -> tuple[int, str]:
    match = re.fullmatch(r"classes(\d*)\.dex", name)
    if match is None:
        return (10**9, name)
    suffix = match.group(1)
    return (0 if suffix == "" else int(suffix), name)


def _walk_expired(started: float, limit_seconds: float) -> bool:
    return (time.monotonic() - started) >= limit_seconds


def _remember(items: list[str], code: str) -> None:
    if code not in items:
        items.append(code)


def _emit(payload: dict[str, Any]) -> int:
    sys.stdout.buffer.write(json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))
    return 0 if payload.get("ok") is True else 2


if __name__ == "__main__":
    sys.exit(main())
