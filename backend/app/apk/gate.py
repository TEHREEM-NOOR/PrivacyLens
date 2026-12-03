"""Standard-library APK container gate.

The gate checks that an upload is a bounded ZIP with a single root
``AndroidManifest.xml`` entry. It does not extract the archive, install it, or
interpret Android bytecode. A successful result is not a trust or safety verdict.
"""

import hashlib
import os
import stat
import tempfile
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from app.apk.exceptions import ApkContainerError, ApkContainerRejected
from app.apk.models import ApkContainerLimits, ApkContainerValidation

_ZIP_LOCAL_HEADER = b"PK\x03\x04"
_EXACT_MANIFEST = "AndroidManifest.xml"
_MANIFEST_FOLDED = "androidmanifest.xml"
_READ_CHUNK = 64 * 1024

# General-purpose bit 0. Encrypted entries cannot be checked without a password,
# and this gate does not try passwords.
_ENCRYPTED_FLAG = 0x1

# Unix symlink in the high 16 bits of external_attr (S_IFLNK). Never extract,
# and do not leave a symlink marker for a later task to follow.
_SYMLINK_MODE = 0o120000
_FILE_TYPE_MASK = 0o170000

_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)

_MESSAGES = {
    "empty_upload": "The upload is empty.",
    "file_too_large": "The upload exceeds the configured APK size limit.",
    "invalid_upload": "The upload body is not a binary file.",
    "invalid_signature": "The file does not start with a ZIP local file header.",
    "corrupt_archive": "The ZIP archive is invalid or corrupted.",
    "encrypted_entry": "Encrypted ZIP entries are not accepted.",
    "unsupported_compression": "The archive uses a compression method this gate does not accept.",
    "unsafe_entry_name": "The archive contains an unsafe entry name.",
    "duplicate_manifest": "The archive contains more than one AndroidManifest.xml entry.",
    "duplicate_entry": "The archive contains a duplicate entry name.",
    "missing_manifest": "The archive has no root-level AndroidManifest.xml entry.",
    "manifest_not_at_root": "AndroidManifest.xml must be a root-level entry, not a path inside a directory.",
    "ambiguous_manifest": "The archive has an ambiguous AndroidManifest.xml name.",
    "too_many_entries": "The archive has too many entries.",
    "entry_too_large": "An archive entry declares an uncompressed size above the limit.",
    "uncompressed_too_large": "The archive's total declared uncompressed size exceeds the limit.",
    "compression_ratio_exceeded": "An archive entry exceeds the compression ratio limit.",
    "invalid_entry_size": "An archive entry has invalid size metadata.",
    "suspicious_structure": "The archive structure is not accepted.",
    "temp_cleanup_failed": "The temporary APK file could not be deleted.",
}


def _reject(code: str) -> None:
    raise ApkContainerRejected(_MESSAGES[code], error_code=code)


def _manifest_role(name: str) -> str | None:
    """Classify a name that looks like a manifest. Does not normalize the path."""
    bare = name[:-1] if name.endswith("/") else name
    leaf = bare.split("/")[-1]
    if leaf.casefold() != _MANIFEST_FOLDED:
        return None
    if name == _EXACT_MANIFEST:
        return "exact"
    if leaf == _EXACT_MANIFEST:
        return "nested"
    return "case_variant"


def unsafe_entry_name(name: str, *, max_name_bytes: int) -> bool:
    """Return True when ``name`` is not a safe relative ZIP path.

    The check is string-based so Windows and Linux accept the same names.
    It does not call ``Path.resolve`` and does not convert backslashes to slashes.
    """
    if not isinstance(name, str) or name == "":
        return True
    try:
        encoded = name.encode("utf-8", errors="strict")
    except UnicodeError:
        return True
    if len(encoded) > max_name_bytes or b"\x00" in encoded:
        return True
    if "\\" in name or ":" in name or name.startswith("/"):
        return True
    if any(ord(character) < 32 for character in name):
        return True

    bare = name[:-1] if name.endswith("/") else name
    if bare == "":
        return True
    for part in bare.split("/"):
        if part in {"", ".", ".."}:
            return True
        if part.endswith(" ") or part.endswith("."):
            return True
        stem = part.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED:
            return True
    return False


class ApkContainerGate:
    """Copy an upload to a private temp file, validate the ZIP, then delete it."""

    def __init__(
        self,
        limits: ApkContainerLimits | None = None,
        *,
        temp_dir: Path | str | None = None,
    ) -> None:
        self.limits = limits or ApkContainerLimits()
        self.temp_dir = Path(temp_dir) if temp_dir is not None else None
        self.last_temp_path: Path | None = None

    @contextmanager
    def validate(self, source: bytes | bytearray | memoryview | BinaryIO) -> Iterator[ApkContainerValidation]:
        """Yield container facts while the temp file exists, then delete it.

        The file is removed after success, after ``ApkContainerRejected``, and
        after any other exception raised by this method or by the caller.
        """
        path = self._allocate()
        self.last_temp_path = path
        try:
            size_bytes, digest = _copy_bounded(source, path, self.limits.max_apk_bytes)
            _require_local_header(path)
            summary = _inspect_archive(path, size_bytes, self.limits)
            yield ApkContainerValidation(
                size_bytes=size_bytes,
                sha256=digest,
                entry_count=summary[0],
                declared_uncompressed_bytes=summary[1],
                manifest_name=_EXACT_MANIFEST,
                archive_path=path,
            )
        finally:
            _delete_temp(path)

    def _allocate(self) -> Path:
        directory = str(self.temp_dir) if self.temp_dir is not None else None
        if directory is not None:
            Path(directory).mkdir(parents=True, exist_ok=True)
        descriptor, raw_name = tempfile.mkstemp(
            prefix="privacylens-apk-",
            suffix=".bin",
            dir=directory,
        )
        os.close(descriptor)
        return Path(raw_name)


def _copy_bounded(source: bytes | bytearray | memoryview | BinaryIO, path: Path, max_bytes: int) -> tuple[int, str]:
    """Write at most ``max_bytes`` and hash the bytes that were accepted.

    A known oversized ``bytes`` object is rejected before it is written.
    A stream is written until one extra chunk crosses the cap, then rejected.
    The caller deletes ``path`` in every case.
    """
    if isinstance(source, memoryview):
        source = source.tobytes()
    if isinstance(source, (bytes, bytearray)):
        size = len(source)
        if size == 0:
            _reject("empty_upload")
        if size > max_bytes:
            _reject("file_too_large")
        digest = hashlib.sha256(source).hexdigest()
        path.write_bytes(source)
        return size, digest

    hasher = hashlib.sha256()
    total = 0
    try:
        with path.open("wb") as handle:
            while True:
                chunk = source.read(_READ_CHUNK)
                if chunk is None or chunk == b"":
                    break
                if not isinstance(chunk, (bytes, bytearray)):
                    _reject("invalid_upload")
                total += len(chunk)
                if total > max_bytes:
                    _reject("file_too_large")
                handle.write(chunk)
                hasher.update(chunk)
    except ApkContainerRejected:
        raise
    except OSError as exc:
        raise ApkContainerRejected(_MESSAGES["corrupt_archive"], error_code="corrupt_archive") from exc
    if total == 0:
        _reject("empty_upload")
    return total, hasher.hexdigest()


def _require_local_header(path: Path) -> None:
    """APK files are ZIP archives and start with a local file header.

    An empty ZIP (end-of-central-directory only) and a spanned archive do not.
    A ``.apk`` filename is not consulted.
    """
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError as exc:
        raise ApkContainerRejected(_MESSAGES["corrupt_archive"], error_code="corrupt_archive") from exc
    if magic != _ZIP_LOCAL_HEADER:
        _reject("invalid_signature")


def _inspect_archive(path: Path, size_bytes: int, limits: ApkContainerLimits) -> tuple[int, int]:
    try:
        archive = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise ApkContainerRejected(_MESSAGES["corrupt_archive"], error_code="corrupt_archive") from exc

    with archive:
        try:
            entries = archive.infolist()
        except (zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
            raise ApkContainerRejected(_MESSAGES["corrupt_archive"], error_code="corrupt_archive") from exc

        if len(entries) > limits.max_entries:
            _reject("too_many_entries")

        seen: set[str] = set()
        total_uncompressed = 0
        for info in entries:
            _check_entry_metadata(info, seen, size_bytes, limits)
            total_uncompressed += max(info.file_size, 0)
            if total_uncompressed > limits.max_total_uncompressed_bytes:
                _reject("uncompressed_too_large")

        _require_root_manifest(seen)
        try:
            _verify_entry_bytes(archive, entries, limits)
        except ApkContainerRejected:
            raise
        except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, OSError) as exc:
            raise ApkContainerRejected(_MESSAGES["corrupt_archive"], error_code="corrupt_archive") from exc
    return len(entries), total_uncompressed


def _check_entry_metadata(
    info: zipfile.ZipInfo,
    seen: set[str],
    archive_size: int,
    limits: ApkContainerLimits,
) -> None:
    # orig_filename is the central-directory string before zipfile strips NUL
    # bytes or, on Windows, rewrites backslashes. filename is the sanitized
    # form. A difference means the raw name is not a plain relative ZIP path.
    name = info.orig_filename
    if not isinstance(name, str) or name != info.filename:
        _reject("unsafe_entry_name")
    if unsafe_entry_name(name, max_name_bytes=limits.max_entry_name_bytes):
        _reject("unsafe_entry_name")
    if name in seen:
        if _manifest_role(name) is not None:
            _reject("duplicate_manifest")
        _reject("duplicate_entry")
    seen.add(name)

    if info.flag_bits & _ENCRYPTED_FLAG:
        _reject("encrypted_entry")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        _reject("unsupported_compression")
    if _is_symlink(info):
        _reject("suspicious_structure")

    file_size = info.file_size
    compress_size = info.compress_size
    if file_size < 0 or compress_size < 0:
        _reject("invalid_entry_size")
    if compress_size > archive_size:
        _reject("invalid_entry_size")
    if info.header_offset < 0 or info.header_offset >= archive_size:
        _reject("suspicious_structure")

    if info.compress_type == zipfile.ZIP_STORED:
        if file_size != compress_size:
            _reject("invalid_entry_size")
    elif compress_size == 0 and file_size > 0:
        _reject("invalid_entry_size")

    if file_size > limits.max_entry_uncompressed_bytes:
        _reject("entry_too_large")
    # Integer comparison avoids treating a 100.0 ratio as over the cap.
    if compress_size > 0 and file_size > compress_size * limits.max_compression_ratio:
        _reject("compression_ratio_exceeded")


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = info.external_attr >> 16
    return stat.S_IFMT(unix_mode) == _SYMLINK_MODE or (unix_mode & _FILE_TYPE_MASK) == _SYMLINK_MODE


def _require_root_manifest(names: set[str]) -> None:
    roles = {name: _manifest_role(name) for name in names}
    roles = {name: role for name, role in roles.items() if role is not None}
    exact = [name for name, role in roles.items() if role == "exact"]
    if any(role == "case_variant" for role in roles.values()):
        _reject("ambiguous_manifest")
    if exact and any(role == "nested" for role in roles.values()):
        _reject("ambiguous_manifest")
    if not exact and any(role == "nested" for role in roles.values()):
        _reject("manifest_not_at_root")
    if len(exact) != 1:
        _reject("missing_manifest")


def _verify_entry_bytes(
    archive: zipfile.ZipFile,
    entries: list[zipfile.ZipInfo],
    limits: ApkContainerLimits,
) -> None:
    """Read each member with a cap so CRC failures surface without extracting to disk.

    Declared sizes were already bounded. Python's ZIP reader stops at the
    declared uncompressed size for stored and deflated members.
    """
    total_read = 0
    for info in entries:
        if info.is_dir():
            if info.file_size != 0:
                _reject("suspicious_structure")
            continue
        remaining = info.file_size
        if remaining == 0:
            continue
        read = 0
        with archive.open(info, "r") as member:
            while read < remaining:
                chunk = member.read(min(_READ_CHUNK, remaining - read))
                if not chunk:
                    _reject("corrupt_archive")
                read += len(chunk)
                total_read += len(chunk)
                if read > remaining or read > limits.max_entry_uncompressed_bytes:
                    _reject("suspicious_structure")
                if total_read > limits.max_total_uncompressed_bytes:
                    _reject("uncompressed_too_large")


def _delete_temp(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        raise ApkContainerError(
            _MESSAGES["temp_cleanup_failed"],
            error_code="temp_cleanup_failed",
        ) from exc
