"""M4-T05 bounded DEX inspection.

Fixtures are synthetic DEX files generated in memory. No APK is downloaded
or stored, and the tests do not install or execute an application.
"""

import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.apk.dex import DexInspectionLimits
from app.apk.exceptions import ApkParseTimeout, ApkParserFailed
from app.apk.extract import ApkManifestExtractor
from app.apk.sdk_service import AndroidSdkService
from tests.helpers.synthetic_axml import (
    compile_manifest,
    full_manifest_apk,
    manifest_archive,
    sparse_manifest_tree,
    zip_archive,
)
from tests.helpers.synthetic_dex import build_dex

_ADS = "Lcom/google/android/gms/ads/MobileAds;"
_ADS_REQUEST = "Lcom/google/android/gms/ads/AdRequest;"
_ADSAFETY = "Lcom/google/android/gms/adsafety/Safe;"
_APP = "Lcom/example/app/MainActivity;"
_OTHER = "Lcom/example/app/Other;"
_THIRD = "Lcom/example/app/Third;"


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


def _apk(dex_files: list[bytes], extra: list[tuple[str, bytes]] | None = None) -> bytes:
    entries: list[tuple[str, bytes]] = []
    for index, payload in enumerate(dex_files):
        name = "classes.dex" if index == 0 else f"classes{index + 1}.dex"
        entries.append((name, payload))
    if extra:
        entries.extend(extra)
    return manifest_archive(compile_manifest(sparse_manifest_tree()), entries)


def test_parent_process_does_not_import_androguard() -> None:
    script = (
        "import app.apk, app.apk.extract, app.apk.sdk_service, sys; "
        "raise SystemExit(1 if 'androguard' in sys.modules else 0)"
    )
    completed = __import__("subprocess").run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0


def test_real_dex_prefix_match_and_cleanup(tmp_path: Path) -> None:
    payload = _apk([build_dex([_ADS, _ADS_REQUEST, _ADSAFETY, _APP])])
    extractor = _extractor(tmp_path)
    inspection = extractor.inspect_dex(payload)

    assert inspection.status == "completed"
    assert inspection.coverage == "complete"
    assert inspection.parser_version == "4.1.4"
    assert inspection.isolation == "child_process"
    assert inspection.dex_files_inspected == ("classes.dex",)
    assert inspection.classes_examined == 4
    assert _ADS in inspection.class_descriptors
    detection = AndroidSdkService().analyze(inspection)
    assert [item.sdk_id for item in detection.matches] == ["google_mobile_ads"]
    assert detection.matches[0].supporting_classes == (_ADS, _ADS_REQUEST)
    assert detection.unmatched is not None
    assert detection.unmatched.classes_unmatched == 2
    _assert_removed(extractor)


def test_class_limit_is_reported_as_partial(tmp_path: Path) -> None:
    payload = _apk([build_dex([_OTHER, _THIRD, _APP])])
    extractor = _extractor(tmp_path)
    inspection = extractor.inspect_dex(payload, dex_limits=DexInspectionLimits(max_classes=1))

    assert inspection.status == "partial"
    assert inspection.coverage == "partial"
    assert inspection.classes_examined == 1
    assert inspection.class_descriptors == (_OTHER,)
    assert "class_limit" in inspection.limit_reasons
    assert inspection.status != "completed"
    evidence = AndroidSdkService().prepare_evidence(
        inspection,
        target_id=uuid.uuid4(),
        observed_at=datetime.now(timezone.utc),
    )
    assert len(evidence) == 1
    assert evidence[0].evidence_type.value == "UNKNOWN"
    assert "not a complete scan" in evidence[0].description
    _assert_removed(extractor)


def test_dex_file_limit_leaves_later_files_unread(tmp_path: Path) -> None:
    payload = _apk(
        [
            build_dex([_APP]),
            build_dex([_ADS]),
            build_dex([_OTHER]),
        ]
    )
    extractor = _extractor(tmp_path)
    inspection = extractor.inspect_dex(payload, dex_limits=DexInspectionLimits(max_dex_files=1))

    assert inspection.status == "partial"
    assert inspection.coverage == "partial"
    assert inspection.dex_files_discovered == 3
    assert inspection.dex_files_inspected == ("classes.dex",)
    assert "dex_file_limit" in inspection.limit_reasons
    assert _ADS not in inspection.class_descriptors
    assert inspection.classes_examined == 1
    _assert_removed(extractor)


def test_output_size_limit_is_partial(tmp_path: Path) -> None:
    payload = _apk([build_dex([_APP, _OTHER])])
    extractor = _extractor(tmp_path)
    inspection = extractor.inspect_dex(payload, dex_limits=DexInspectionLimits(max_output_bytes=30))

    assert inspection.status == "partial"
    assert inspection.classes_examined == 1
    assert "output_size" in inspection.limit_reasons
    assert inspection.coverage == "partial"
    _assert_removed(extractor)


def test_walk_deadline_stops_before_reading_classes(tmp_path: Path) -> None:
    payload = _apk([build_dex([_ADS, _APP])])
    extractor = _extractor(tmp_path)
    inspection = extractor.inspect_dex(payload, dex_limits=DexInspectionLimits(max_walk_seconds=0))

    assert inspection.status == "partial"
    assert inspection.coverage == "partial"
    assert inspection.classes_examined == 0
    assert inspection.dex_files_inspected == ()
    assert "analysis_duration" in inspection.limit_reasons
    assert (
        AndroidSdkService().prepare_evidence(
            inspection,
            target_id=uuid.uuid4(),
            observed_at=datetime.now(timezone.utc),
        )
        == []
    )
    _assert_removed(extractor)


def test_analysis_timeout_terminates_the_child_and_cleans_up(tmp_path: Path) -> None:
    extractor = _extractor(
        tmp_path,
        timeout_seconds=1,
        worker_command=[sys.executable, "-c", "import time; time.sleep(30)"],
    )
    with pytest.raises(ApkParseTimeout) as caught:
        extractor.inspect_dex(sparse_manifest_apk())

    assert caught.value.error_code == "parser_timeout"
    assert "Traceback" not in str(caught.value)
    _assert_removed(extractor)


def test_child_process_failure_cleans_up_without_a_traceback(tmp_path: Path) -> None:
    extractor = _extractor(
        tmp_path,
        worker_command=[
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('Traceback (most recent call last): secret-parser-path'); sys.exit(1)",
        ],
    )
    with pytest.raises(ApkParserFailed) as caught:
        extractor.inspect_dex(sparse_manifest_apk())

    assert caught.value.error_code == "parser_failed"
    assert "secret-parser-path" not in str(caught.value)
    assert "Traceback" not in str(caught.value)
    _assert_removed(extractor)


def test_malformed_dex_stays_in_the_dex_result(tmp_path: Path) -> None:
    payload = _apk([b"this is not a dex file"])
    extractor = _extractor(tmp_path)
    inspection = extractor.inspect_dex(payload)

    assert inspection.status == "failed"
    assert inspection.coverage == "failed"
    assert inspection.classes_examined == 0
    assert inspection.dex_files_unreadable == ("classes.dex",)
    assert "dex_unreadable" in inspection.warnings
    assert "Traceback" not in " ".join(inspection.warnings)
    assert AndroidSdkService().analyze(inspection).unmatched is None
    _assert_removed(extractor)


def test_manifest_extraction_still_works_when_dex_is_malformed(tmp_path: Path) -> None:
    payload = _apk([b"this is not a dex file"])
    extractor = _extractor(tmp_path)
    result = extractor.extract(payload)

    assert result.parser.status == "completed"
    assert result.package_name.value == "com.example.sparse"
    _assert_removed(extractor)


def test_manifest_extraction_still_works_for_the_existing_fixture(tmp_path: Path) -> None:
    extractor = _extractor(tmp_path)
    result = extractor.extract(full_manifest_apk())

    assert result.parser.status == "completed"
    assert result.package_name.value == "com.example.privacylens"
    assert result.parser.parser_version == "4.1.4"
    _assert_removed(extractor)


def test_nested_archive_is_not_opened(tmp_path: Path) -> None:
    nested = zip_archive([("classes.dex", build_dex([_ADS]))])
    payload = _apk([build_dex([_APP])], extra=[("assets/library.apk", nested)])
    extractor = _extractor(tmp_path)
    inspection = extractor.inspect_dex(payload)

    assert inspection.status == "completed"
    assert inspection.dex_files_discovered == 1
    assert _ADS not in inspection.class_descriptors
    assert AndroidSdkService().analyze(inspection).matches == ()
    _assert_removed(extractor)


def sparse_manifest_apk() -> bytes:
    return manifest_archive(compile_manifest(sparse_manifest_tree()))
