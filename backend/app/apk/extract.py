"""Run manifest extraction inside the APK container gate.

The parser sees ``archive_path`` only while ``ApkContainerGate.validate`` is
open. The gate deletes that file when the block ends, including when the
child times out or returns a failure. This module does not import Androguard.
The child process does.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, TypeVar

from app.apk.dex import (
    ENV_MAX_CLASSES,
    ENV_MAX_DEX_FILES,
    ENV_MAX_OUTPUT_BYTES,
    ENV_MAX_WALK_SECONDS,
    DexInspection,
    DexInspectionLimits,
    build_dex_inspection,
)
from app.apk.exceptions import (
    ApkAnalysisError,
    ApkContainerError,
    ApkManifestUnreadable,
    ApkParseTimeout,
    ApkParserFailed,
    ApkParserVersionMismatch,
)
from app.apk.extraction import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_STDOUT_BYTES,
    REQUIRED_ANDROGUARD_VERSION,
    ApkManifestExtraction,
    WorkerPayloadError,
    build_extraction,
)
from app.apk.gate import ApkContainerGate
from app.apk.models import ApkContainerLimits, ApkContainerValidation

_BACKEND_ROOT = Path(__file__).resolve().parents[2]
_Parsed = TypeVar("_Parsed")
_ERROR_TYPES = {
    "malformed_manifest": (
        ApkManifestUnreadable,
        "The Android manifest could not be parsed.",
    ),
    "parser_version_mismatch": (
        ApkParserVersionMismatch,
        "The APK parser version is not the pinned Androguard release.",
    ),
    "manifest_limit_exceeded": (
        ApkParserFailed,
        "The manifest is larger than the parser limit.",
    ),
    "parser_failed": (
        ApkParserFailed,
        "The APK parser failed.",
    ),
}


@dataclass(frozen=True)
class ApkStaticRun:
    """One gate-scoped read of the manifest and the DEX class list.

    ``manifest`` is absent when the child could not return a manifest. The
    hash and size still come from the container gate. ``archive_path`` is not
    included: the gate has deleted the temporary file before this is returned.
    """

    size_bytes: int
    sha256: str
    manifest: ApkManifestExtraction | None
    dex: DexInspection | None
    error_code: str | None
    error_message: str | None


class ApkManifestExtractor:
    """Validate an archive, parse it in a child process, then confirm cleanup."""

    def __init__(
        self,
        limits: ApkContainerLimits | None = None,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        worker_command: list[str] | None = None,
        temp_dir: Path | str | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("Parser timeout must be positive.")
        self.limits = limits
        self.timeout_seconds = timeout_seconds
        self.worker_command = worker_command
        self.temp_dir = temp_dir
        self.last_archive_path: Path | None = None
        self._dex_limits: DexInspectionLimits | None = None

    def extract(self, source: bytes | bytearray | memoryview | BinaryIO) -> ApkManifestExtraction:
        """Read the manifest. The child may also list DEX classes; that list is ignored here."""
        return self._run_inside_gate(source, self._manifest_from_payload)

    def analyze(
        self,
        source: bytes | bytearray | memoryview | BinaryIO,
        *,
        dex_limits: DexInspectionLimits | None = None,
    ) -> ApkStaticRun:
        """Parse the manifest and list DEX classes during one open gate.

        A manifest failure returns a run with the container hash and no
        manifest. A container rejection still raises and is not a run.
        """
        self._dex_limits = dex_limits or DexInspectionLimits()
        gate = ApkContainerGate(self.limits, temp_dir=self.temp_dir)
        try:
            with gate.validate(source) as container:
                self.last_archive_path = container.archive_path
                try:
                    payload = self._run_worker(container.archive_path)
                except ApkAnalysisError as exc:
                    return ApkStaticRun(
                        size_bytes=container.size_bytes,
                        sha256=container.sha256,
                        manifest=None,
                        dex=None,
                        error_code=exc.error_code,
                        error_message=exc.message,
                    )
                try:
                    manifest = self._manifest_from_payload(payload, container)
                    dex = self._dex_from_payload(payload, container)
                except WorkerPayloadError as exc:
                    _raise_parser_error(exc.error_code)
                return ApkStaticRun(
                    size_bytes=container.size_bytes,
                    sha256=container.sha256,
                    manifest=manifest,
                    dex=dex,
                    error_code=None,
                    error_message=None,
                )
        finally:
            self._dex_limits = None
            self.last_archive_path = gate.last_temp_path
            if self.last_archive_path is not None and self.last_archive_path.exists():
                raise ApkContainerError(
                    "The temporary APK file was still present after parsing.",
                    error_code="temp_cleanup_failed",
                )

    def inspect_dex(
        self,
        source: bytes | bytearray | memoryview | BinaryIO,
        *,
        dex_limits: DexInspectionLimits | None = None,
    ) -> DexInspection:
        """List class descriptors in the child process while the gate holds the temp file."""
        self._dex_limits = dex_limits or DexInspectionLimits()
        try:
            return self._run_inside_gate(source, self._dex_from_payload)
        finally:
            self._dex_limits = None

    def _run_inside_gate(
        self,
        source: bytes | bytearray | memoryview | BinaryIO,
        build: Callable[[dict, ApkContainerValidation], _Parsed],
    ) -> _Parsed:
        gate = ApkContainerGate(self.limits, temp_dir=self.temp_dir)
        try:
            with gate.validate(source) as container:
                self.last_archive_path = container.archive_path
                payload = self._run_worker(container.archive_path)
                try:
                    result = build(payload, container)
                except WorkerPayloadError as exc:
                    _raise_parser_error(exc.error_code)
            return result
        finally:
            self.last_archive_path = gate.last_temp_path
            if self.last_archive_path is not None and self.last_archive_path.exists():
                raise ApkContainerError(
                    "The temporary APK file was still present after parsing.",
                    error_code="temp_cleanup_failed",
                )

    def _manifest_from_payload(
        self,
        payload: dict,
        container: ApkContainerValidation,
    ) -> ApkManifestExtraction:
        return build_extraction(
            payload,
            size_bytes=container.size_bytes,
            sha256=container.sha256,
            timeout_seconds=self.timeout_seconds,
        )

    def _dex_from_payload(self, payload: dict, container: ApkContainerValidation) -> DexInspection:
        del container
        return build_dex_inspection(
            payload.get("dex"),
            parser=payload.get("parser"),
            parser_version=payload.get("parser_version"),
            timeout_seconds=self.timeout_seconds,
        )

    def _run_worker(self, archive_path: Path) -> dict:
        command = list(self.worker_command) if self.worker_command is not None else [
            sys.executable,
            "-m",
            "app.apk.worker",
        ]
        command.append(str(archive_path))
        env = os.environ.copy()
        root = str(_BACKEND_ROOT)
        previous = env.get("PYTHONPATH")
        env["PYTHONPATH"] = root if not previous else root + os.pathsep + previous
        limits = self._dex_limits if self._dex_limits is not None else DexInspectionLimits()
        env[ENV_MAX_DEX_FILES] = str(limits.max_dex_files)
        env[ENV_MAX_CLASSES] = str(limits.max_classes)
        env[ENV_MAX_WALK_SECONDS] = str(limits.max_walk_seconds)
        env[ENV_MAX_OUTPUT_BYTES] = str(limits.max_output_bytes)
        process = subprocess.Popen(
            command,
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            stdout, _stderr = process.communicate(timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            raise ApkParseTimeout("The APK parser exceeded the time limit.") from None
        if len(stdout) > MAX_STDOUT_BYTES:
            raise ApkParserFailed("The APK parser failed.") from None
        try:
            payload = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApkParserFailed("The APK parser failed.") from None
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            code = payload.get("error_code") if isinstance(payload, dict) else None
            _raise_parser_error(code if isinstance(code, str) else "parser_failed")
        if payload.get("parser_version") != REQUIRED_ANDROGUARD_VERSION or payload.get("parser") != "androguard":
            raise ApkParserVersionMismatch(
                "The APK parser version is not the pinned Androguard release."
            ) from None
        if process.returncode != 0:
            raise ApkParserFailed("The APK parser failed.") from None
        return payload


def extract_manifest(
    source: bytes | bytearray | memoryview | BinaryIO,
    *,
    limits: ApkContainerLimits | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    temp_dir: Path | str | None = None,
) -> ApkManifestExtraction:
    """Parse one in-memory archive. The temporary file is gone when this returns."""
    return ApkManifestExtractor(
        limits,
        timeout_seconds=timeout_seconds,
        temp_dir=temp_dir,
    ).extract(source)


def inspect_apk_dex(
    source: bytes | bytearray | memoryview | BinaryIO,
    *,
    limits: ApkContainerLimits | None = None,
    dex_limits: DexInspectionLimits | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    temp_dir: Path | str | None = None,
) -> DexInspection:
    """List DEX class descriptors. The temporary file is gone when this returns."""
    return ApkManifestExtractor(
        limits,
        timeout_seconds=timeout_seconds,
        temp_dir=temp_dir,
    ).inspect_dex(source, dex_limits=dex_limits)


def _raise_parser_error(code: str) -> None:
    error_type, message = _ERROR_TYPES.get(code, _ERROR_TYPES["parser_failed"])
    if code == "manifest_limit_exceeded":
        raise ApkParserFailed(message, error_code="manifest_limit_exceeded") from None
    raise error_type(message) from None
