"""Security tests for the M4-T02 APK container gate.

Archives are built in memory. No real APK is stored in the repository, and no
Android SDK or network access is required.
"""

import io
import struct
import zipfile
import zlib

import pytest

from app.apk.exceptions import ApkContainerRejected
from app.apk.gate import ApkContainerGate
from app.apk.models import (
    MAX_APK_BYTES,
    MAX_COMPRESSION_RATIO,
    MAX_ENTRY_COUNT,
    MAX_ENTRY_UNCOMPRESSED_BYTES,
    MAX_TOTAL_UNCOMPRESSED_BYTES,
    ApkContainerLimits,
)

_MANIFEST = "AndroidManifest.xml"


def _stored_zip(entries: list[tuple[str, bytes]], *, encrypted: frozenset[str] = frozenset()) -> bytes:
    """Build a stored ZIP, preserving raw entry names (slashes, NUL, drives)."""
    local_parts: list[bytes] = []
    central_parts: list[bytes] = []
    offset = 0
    for name, data in entries:
        name_bytes = name.encode("utf-8")
        crc = zlib.crc32(data) & 0xFFFFFFFF
        flag = 0x800
        if name in encrypted:
            flag |= 0x1
        local = struct.pack(
            "<4sHHHHHIIIHH",
            b"PK\x03\x04",
            20,
            flag,
            0,
            0,
            0,
            crc,
            len(data),
            len(data),
            len(name_bytes),
            0,
        )
        local += name_bytes + data
        central = struct.pack(
            "<4sHHHHHHIIIHHHHHII",
            b"PK\x01\x02",
            20,
            20,
            flag,
            0,
            0,
            0,
            crc,
            len(data),
            len(data),
            len(name_bytes),
            0,
            0,
            0,
            0,
            0,
            offset,
        )
        central += name_bytes
        local_parts.append(local)
        central_parts.append(central)
        offset += len(local)

    local_blob = b"".join(local_parts)
    central_blob = b"".join(central_parts)
    eocd = struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06",
        0,
        0,
        len(entries),
        len(entries),
        len(central_blob),
        len(local_blob),
        0,
    )
    return local_blob + central_blob + eocd


def _valid_apk() -> bytes:
    return _stored_zip(
        [
            (_MANIFEST, b"<manifest package='com.example'/>"),
            ("classes.dex", b"dex-placeholder"),
        ]
    )


def _reject(payload: bytes | io.RawIOBase, tmp_path, code: str, limits: ApkContainerLimits | None = None) -> None:
    gate = ApkContainerGate(limits, temp_dir=tmp_path)
    with pytest.raises(ApkContainerRejected) as caught:
        with gate.validate(payload):
            pytest.fail("rejected archive must not yield a result")
    assert caught.value.error_code == code
    if gate.last_temp_path is not None:
        assert not gate.last_temp_path.exists()
    assert list(tmp_path.iterdir()) == []


class _SizedStream(io.RawIOBase):
    """Stream ``total`` zero bytes without holding them all at once."""

    def __init__(self, total: int) -> None:
        self.left = total

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self.left <= 0:
            return b""
        if size is None or size < 0:
            size = 1024 * 1024
        take = min(size, self.left, 1024 * 1024)
        self.left -= take
        return b"\x00" * take


def test_default_limits_match_documented_budgets():
    limits = ApkContainerLimits()
    assert limits.max_apk_bytes == MAX_APK_BYTES == 32 * 1024 * 1024
    assert limits.max_entries == MAX_ENTRY_COUNT == 5_000
    assert limits.max_entry_uncompressed_bytes == MAX_ENTRY_UNCOMPRESSED_BYTES == 64 * 1024 * 1024
    assert limits.max_total_uncompressed_bytes == MAX_TOTAL_UNCOMPRESSED_BYTES == 128 * 1024 * 1024
    assert limits.max_compression_ratio == MAX_COMPRESSION_RATIO == 100


def test_valid_zip_with_root_manifest(tmp_path):
    payload = _valid_apk()
    gate = ApkContainerGate(temp_dir=tmp_path)
    with gate.validate(payload) as result:
        assert result.manifest_name == _MANIFEST
        assert result.size_bytes == len(payload)
        assert len(result.sha256) == 64
        assert result.entry_count == 2
        assert result.declared_uncompressed_bytes > 0
        assert result.archive_path.is_file()
        assert result.archive_path.parent == tmp_path
        assert result.archive_path.name.startswith("privacylens-apk-")
        assert result.archive_path.suffix == ".bin"
        names = sorted(path.name for path in tmp_path.iterdir())
        assert names == [result.archive_path.name]
        saved = result.archive_path
    assert not saved.exists()
    assert list(tmp_path.iterdir()) == []


def test_empty_upload_rejected(tmp_path):
    _reject(b"", tmp_path, "empty_upload")


def test_file_exceeding_32_mib_rejected(tmp_path):
    _reject(_SizedStream(MAX_APK_BYTES + 1), tmp_path, "file_too_large")


def test_invalid_zip_signature_rejected(tmp_path):
    _reject(b"this-is-not-a-zip", tmp_path, "invalid_signature")


def test_corrupted_zip_rejected(tmp_path):
    _reject(b"PK\x03\x04" + b"\x00" * 40, tmp_path, "corrupt_archive")


def test_missing_manifest_rejected(tmp_path):
    payload = _stored_zip([("readme.txt", b"hello")])
    _reject(payload, tmp_path, "missing_manifest")


def test_manifest_in_subdirectory_rejected(tmp_path):
    payload = _stored_zip([("res/AndroidManifest.xml", b"<manifest/>")])
    _reject(payload, tmp_path, "manifest_not_at_root")


def test_duplicate_manifest_rejected(tmp_path):
    payload = _stored_zip(
        [
            (_MANIFEST, b"one"),
            (_MANIFEST, b"two"),
        ]
    )
    _reject(payload, tmp_path, "duplicate_manifest")


@pytest.mark.parametrize(
    "entry_name",
    [
        "../evil.txt",
        "assets/../../outside.txt",
        "/etc/passwd",
        "/AndroidManifest.xml",
        "C:/Windows/system.ini",
        "C:AndroidManifest.xml",
        "dir\\file.txt",
        "..\\..\\Windows\\system.ini",
        "safe\x00name.txt",
    ],
)
def test_unsafe_entry_names_rejected(entry_name: str, tmp_path):
    payload = _stored_zip(
        [
            (_MANIFEST, b"<manifest/>"),
            (entry_name, b"nope"),
        ]
    )
    _reject(payload, tmp_path, "unsafe_entry_name")
    slipped = tmp_path.parent / "evil.txt"
    assert not slipped.exists()
    assert not (tmp_path / "outside.txt").exists()


def test_excessive_entry_count_rejected(tmp_path):
    limits = ApkContainerLimits(max_entries=3)
    entries = [(_MANIFEST, b"m")]
    entries.extend((f"res/{index}.txt", b"x") for index in range(limits.max_entries))
    _reject(_stored_zip(entries), tmp_path, "too_many_entries", limits)


def test_excessive_individual_uncompressed_size_rejected(tmp_path):
    limits = ApkContainerLimits(max_entry_uncompressed_bytes=32)
    payload = _stored_zip(
        [
            (_MANIFEST, b"m"),
            ("classes.dex", b"d" * 33),
        ]
    )
    _reject(payload, tmp_path, "entry_too_large", limits)


def test_excessive_aggregate_uncompressed_size_rejected(tmp_path):
    limits = ApkContainerLimits(
        max_entry_uncompressed_bytes=40,
        max_total_uncompressed_bytes=50,
    )
    payload = _stored_zip(
        [
            (_MANIFEST, b"m" * 30),
            ("classes.dex", b"d" * 30),
        ]
    )
    _reject(payload, tmp_path, "uncompressed_too_large", limits)


def test_excessive_compression_ratio_rejected(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_MANIFEST, b"\x00" * 200_000)
    payload = buffer.getvalue()
    assert len(payload) < 32 * 1024 * 1024
    _reject(payload, tmp_path, "compression_ratio_exceeded")


def test_encrypted_entry_rejected(tmp_path):
    payload = _stored_zip(
        [(_MANIFEST, b"<manifest/>")],
        encrypted=frozenset({_MANIFEST}),
    )
    _reject(payload, tmp_path, "encrypted_entry")


def test_temp_file_deleted_after_success(tmp_path):
    gate = ApkContainerGate(temp_dir=tmp_path)
    with gate.validate(_valid_apk()) as result:
        assert result.archive_path.exists()
        created = result.archive_path
    assert created is gate.last_temp_path
    assert not created.exists()
    assert list(tmp_path.iterdir()) == []


def test_temp_file_deleted_after_validation_failure(tmp_path):
    gate = ApkContainerGate(temp_dir=tmp_path)
    with pytest.raises(ApkContainerRejected) as caught:
        with gate.validate(b"PK\x03\x04" + b"broken"):
            pass
    assert caught.value.error_code == "corrupt_archive"
    assert gate.last_temp_path is not None
    assert not gate.last_temp_path.exists()
    assert list(tmp_path.iterdir()) == []


def test_temp_file_deleted_after_unexpected_exception(tmp_path):
    gate = ApkContainerGate(temp_dir=tmp_path)
    with pytest.raises(RuntimeError, match="boom"):
        with gate.validate(_valid_apk()) as result:
            created = result.archive_path
            assert created.exists()
            raise RuntimeError("boom")
    assert not created.exists()
    assert list(tmp_path.iterdir()) == []
