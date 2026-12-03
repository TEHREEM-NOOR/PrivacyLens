"""Typed failures for the APK container gate.

Messages name the rule that failed. They do not echo archive entry names,
file bytes, or caller-supplied filenames.
"""


class ApkContainerError(Exception):
    """Base error for APK container intake."""

    error_code: str = "apk_container_error"

    def __init__(self, message: str, *, error_code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code


class ApkContainerRejected(ApkContainerError):
    """The upload failed a container rule and must not be parsed further."""

    error_code = "apk_container_rejected"


class ApkAnalysisError(ApkContainerError):
    """The container was accepted, but manifest parsing did not finish.

    Messages stay fixed. They do not include parser tracebacks, archive entry
    names, or the temporary path.
    """

    error_code = "apk_analysis_error"


class ApkManifestUnreadable(ApkAnalysisError):
    """The ZIP passed the container gate and the manifest could not be parsed."""

    error_code = "malformed_manifest"


class ApkParserFailed(ApkAnalysisError):
    """The parser child exited without a usable result."""

    error_code = "parser_failed"


class ApkParseTimeout(ApkAnalysisError):
    """The parser child exceeded its time limit and was terminated."""

    error_code = "parser_timeout"


class ApkParserVersionMismatch(ApkAnalysisError):
    """The child reported an Androguard version other than the pinned release."""

    error_code = "parser_version_mismatch"
