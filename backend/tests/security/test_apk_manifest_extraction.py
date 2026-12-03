"""M4-T03 manifest extraction.

Fixtures are synthetic binary manifests generated in memory. No APK is stored
in the repository, and the tests do not use the network, an emulator, or
the Android SDK.
"""

import hashlib
import sys
from pathlib import Path

import pytest

from app.apk.exceptions import (
    ApkContainerRejected,
    ApkManifestUnreadable,
    ApkParseTimeout,
    ApkParserFailed,
    ApkParserVersionMismatch,
)
from app.apk.extract import ApkManifestExtractor
from tests.helpers.synthetic_axml import (
    full_manifest_apk,
    malformed_manifest_apk,
    signed_v1_apk,
    sparse_manifest_apk,
    unreadable_certificate_apk,
    zip_archive,
)

_DECLARED = "DECLARED"
_OBSERVED = "OBSERVED"
_UNKNOWN = "UNKNOWN"


def _extractor(
    tmp_path: Path,
    *,
    timeout_seconds: float = 60.0,
    worker_command: list[str] | None = None,
) -> ApkManifestExtractor:
    return ApkManifestExtractor(
        temp_dir=tmp_path,
        timeout_seconds=timeout_seconds,
        worker_command=worker_command,
    )


def _assert_removed(extractor: ApkManifestExtractor) -> None:
    assert extractor.last_archive_path is not None
    assert extractor.last_archive_path.name.startswith("privacylens-apk-")
    assert not extractor.last_archive_path.exists()


def _codes(result) -> set[str]:
    return {warning.code for warning in result.warnings}


def test_parent_process_does_not_import_androguard(tmp_path: Path) -> None:
    script = "import app.apk.extract, sys; raise SystemExit(1 if 'androguard' in sys.modules else 0)"
    completed = __import__("subprocess").run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0


def test_valid_manifest_metadata_components_and_cleanup(tmp_path: Path) -> None:
    payload = full_manifest_apk()
    extractor = _extractor(tmp_path)
    result = extractor.extract(payload)

    assert result.parser.status == "completed"
    assert result.parser.parser == "androguard"
    assert result.parser.parser_version == "4.1.4"
    assert result.parser.isolation == "child_process"
    assert result.parser.timeout_seconds == 60.0
    if sys.platform == "win32":
        assert result.parser.memory_limit == "unsupported"
    else:
        assert result.parser.memory_limit in {"unsupported", "rlimit_as_512mib"}

    assert result.file_size.value == len(payload)
    assert result.file_size.evidence_type == _OBSERVED
    assert result.file_size.detection_method == "apk_container_inspection"
    assert result.sha256.value == hashlib.sha256(payload).hexdigest()
    assert result.sha256.evidence_type == _OBSERVED
    assert "privacylens-apk-" not in str(result.as_dict())

    assert result.package_name.availability == "present"
    assert result.package_name.value == "com.example.privacylens"
    assert result.package_name.evidence_type == _DECLARED
    assert result.package_name.source == "androguard_manifest"
    assert result.version_name.value == "1.2.3"
    assert result.version_code.value == "7"
    assert result.min_sdk_version.value == "21"
    assert result.target_sdk_version.value == "34"
    assert result.max_sdk_version.availability == "absent"
    assert result.max_sdk_version.value is None
    assert result.application_label.value == "Privacy Lens"
    assert result.resolved_application_name.value == "Privacy Lens"
    assert result.resolved_application_name.evidence_type == _DECLARED

    assert result.debuggable.value == "true"
    assert result.debuggable.evidence_type == _DECLARED
    assert result.allow_backup.value == "false"
    assert result.uses_cleartext_traffic.value == "true"
    assert result.network_security_config.availability == "unresolved"
    assert result.network_security_config.value == "@7F140001"
    assert result.network_security_config.evidence_type == _DECLARED

    assert [item.name.value for item in result.permissions] == [
        "android.permission.INTERNET",
        "android.permission.INTERNET",
        "android.permission.CAMERA",
    ]
    assert all(item.evidence_type == _DECLARED for item in result.permissions)
    assert all(item.runtime_grant == "not_established" for item in result.permissions)
    assert all(item.runtime_use == "not_established" for item in result.permissions)
    assert all(item.max_sdk_version.availability == "absent" for item in result.permissions)

    kinds = [item.component_type for item in result.components]
    assert kinds == ["activity", "activity", "service", "receiver", "provider"]
    main, hidden, service, receiver, provider = result.components
    assert main.name.value == "com.example.privacylens.MainActivity"
    assert main.attributes["exported"].value == "true"
    assert main.attributes["exported"].evidence_type == _DECLARED
    assert main.attributes["enabled"].availability == "absent"
    assert main.intent_filters[0].actions[0].value == "android.intent.action.MAIN"
    assert main.intent_filters[0].categories[0].value == "android.intent.category.LAUNCHER"
    assert main.intent_filters[0].data[0]["scheme"].value == "https"
    assert main.intent_filters[0].data[0]["host"].value == "example.test"
    assert main.intent_filters[0].evidence_type == _DECLARED

    assert hidden.name.value == "com.example.privacylens.HiddenActivity"
    assert hidden.attributes["exported"].availability == "absent"
    assert hidden.attributes["exported"].value is None
    assert hidden.intent_filters == ()

    assert service.attributes["exported"].value == "false"
    assert service.attributes["permission"].value == "android.permission.BIND_JOB_SERVICE"
    assert receiver.intent_filters[0].actions[0].value == "android.intent.action.BOOT_COMPLETED"
    assert provider.attributes["exported"].value == "false"
    assert provider.attributes["authorities"].value == "com.example.privacylens.notes"
    assert provider.intent_filters == ()

    assert result.certificate_status == "unavailable"
    assert result.certificates == ()
    assert result.signature_blocks_present == ()
    assert result.apk_signature_verification == "not_performed"
    assert result.certificate_trust == "not_assessed"
    assert result.not_established.evidence_type == _UNKNOWN
    assert "runtime_permission_grants" in result.not_established.topics
    assert "personal_data_transmission" in result.not_established.topics
    assert "apk_signature_verification_not_performed" in _codes(result)
    assert "certificate_trust_not_assessed" in _codes(result)
    assert "unresolved_resource_reference" in _codes(result)
    assert "signature_certificate_unavailable" not in _codes(result)
    _assert_removed(extractor)


def test_missing_optional_manifest_attributes_stay_absent(tmp_path: Path) -> None:
    result = _extractor(tmp_path).extract(sparse_manifest_apk())

    assert result.package_name.value == "com.example.sparse"
    assert result.version_name.availability == "absent"
    assert result.version_code.availability == "absent"
    assert result.min_sdk_version.availability == "absent"
    assert result.target_sdk_version.availability == "absent"
    assert result.target_sdk_version.value is None
    assert result.max_sdk_version.availability == "absent"
    assert result.application_label.availability == "absent"
    assert result.resolved_application_name.availability == "absent"
    assert result.debuggable.availability == "absent"
    assert result.allow_backup.availability == "absent"
    assert result.uses_cleartext_traffic.availability == "absent"
    assert result.network_security_config.availability == "absent"
    assert result.permissions == ()
    assert result.components == ()
    assert result.certificate_status == "unavailable"
    assert "unresolved_resource_reference" not in _codes(result)


def test_certificate_metadata_is_extracted_without_a_trust_verdict(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.serialization import Encoding

    payload, certificate = signed_v1_apk()
    extractor = _extractor(tmp_path)
    result = extractor.extract(payload)
    expected = hashlib.sha256(certificate.public_bytes(Encoding.DER)).hexdigest()

    assert result.package_name.value == "com.example.sparse"
    assert result.certificate_status == "present"
    assert result.signature_blocks_present == ("v1",)
    assert len(result.certificates) == 1
    found = result.certificates[0]
    assert found.schemes == ("v1",)
    assert "PrivacyLens Test" in found.subject
    assert "PrivacyLens" in found.issuer
    assert found.serial_number == str(0xA11CE)
    assert found.not_valid_before.startswith("2024-01-01")
    assert found.not_valid_after.startswith("2034-01-01")
    assert found.sha256_fingerprint == expected
    assert found.signature_algorithm == "rsassa_pkcs1v15"
    assert found.pkcs7_checked_against_signature_file is True
    assert found.evidence_type == _OBSERVED
    assert found.trust == "not_assessed"
    assert found.source == "androguard_certificate"
    assert "JAR signature (v1)" in found.source_reference
    assert result.apk_signature_verification == "not_performed"
    assert result.certificate_trust == "not_assessed"
    _assert_removed(extractor)


def test_unreadable_certificate_stays_unavailable(tmp_path: Path) -> None:
    extractor = _extractor(tmp_path)
    result = extractor.extract(unreadable_certificate_apk())

    assert result.package_name.value == "com.example.sparse"
    assert result.certificate_status == "unavailable"
    assert result.certificates == ()
    assert "v1" in result.signature_blocks_present
    assert _codes(result) & {"signature_certificate_unavailable", "certificate_der_unreadable"}
    assert result.apk_signature_verification == "not_performed"
    assert result.certificate_trust == "not_assessed"
    _assert_removed(extractor)


def test_malformed_manifest_is_a_typed_error_and_cleans_up(tmp_path: Path) -> None:
    extractor = _extractor(tmp_path)
    with pytest.raises(ApkManifestUnreadable) as caught:
        extractor.extract(malformed_manifest_apk())

    assert caught.value.error_code == "malformed_manifest"
    assert str(caught.value) == "The Android manifest could not be parsed."
    assert "Traceback" not in str(caught.value)
    assert "privacylens-apk-" not in str(caught.value)
    _assert_removed(extractor)


@pytest.mark.parametrize(
    ("payload", "error_code"),
    [
        (b"not a zip", "invalid_signature"),
        (zip_archive([("readme.txt", b"hi")]), "missing_manifest"),
    ],
)
def test_invalid_archive_is_rejected_by_the_gate_before_parsing(
    tmp_path: Path,
    payload: bytes,
    error_code: str,
) -> None:
    marker = tmp_path / "worker-ran"
    command = [
        sys.executable,
        "-c",
        "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text('ran')",
        str(marker),
    ]
    extractor = _extractor(tmp_path, worker_command=command)
    with pytest.raises(ApkContainerRejected) as caught:
        extractor.extract(payload)

    assert caught.value.error_code == error_code
    assert not marker.exists()
    _assert_removed(extractor)


def test_parser_timeout_terminates_the_child_and_cleans_up(tmp_path: Path) -> None:
    extractor = _extractor(
        tmp_path,
        timeout_seconds=1,
        worker_command=[sys.executable, "-c", "import time; time.sleep(30)"],
    )
    with pytest.raises(ApkParseTimeout) as caught:
        extractor.extract(sparse_manifest_apk())

    assert caught.value.error_code == "parser_timeout"
    assert str(caught.value) == "The APK parser exceeded the time limit."
    assert "Traceback" not in str(caught.value)
    _assert_removed(extractor)


def test_child_process_failure_is_structured_and_hides_stderr(tmp_path: Path) -> None:
    extractor = _extractor(
        tmp_path,
        worker_command=[
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('Traceback (most recent call last): secret-parser-path'); sys.exit(1)",
        ],
    )
    with pytest.raises(ApkParserFailed) as caught:
        extractor.extract(sparse_manifest_apk())

    assert caught.value.error_code == "parser_failed"
    assert "secret-parser-path" not in str(caught.value)
    assert "Traceback" not in str(caught.value)
    _assert_removed(extractor)


def test_child_non_json_output_is_a_parser_failure(tmp_path: Path) -> None:
    extractor = _extractor(
        tmp_path,
        worker_command=[sys.executable, "-c", "print('not-json')"],
    )
    with pytest.raises(ApkParserFailed) as caught:
        extractor.extract(sparse_manifest_apk())

    assert caught.value.error_code == "parser_failed"
    assert "not-json" not in str(caught.value)
    _assert_removed(extractor)


def test_parser_version_mismatch_is_rejected(tmp_path: Path) -> None:
    command = [
        sys.executable,
        "-c",
        "import json,sys; json.dump({'ok': True, 'parser': 'androguard', 'parser_version': '5.0.0', 'memory_limit': 'unsupported'}, sys.stdout)",
    ]
    extractor = _extractor(tmp_path, worker_command=command)
    with pytest.raises(ApkParserVersionMismatch) as caught:
        extractor.extract(sparse_manifest_apk())

    assert caught.value.error_code == "parser_version_mismatch"
    assert "5.0.0" not in str(caught.value)
    _assert_removed(extractor)


def test_successful_parse_leaves_no_archive_in_the_temp_directory(tmp_path: Path) -> None:
    extractor = _extractor(tmp_path)
    extractor.extract(sparse_manifest_apk())
    _assert_removed(extractor)
    assert list(tmp_path.glob("privacylens-apk-*")) == []
