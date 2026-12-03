"""Limits and the result of a container-only APK check.

Passing these checks does not mean the file is a safe or trustworthy application.
The gate does not parse AndroidManifest.xml, DEX, or signatures.
"""

from dataclasses import dataclass
from pathlib import Path

# 32 MiB is the product cap for this milestone. It is large enough for many
# small and mid-size APKs and small enough that a single request cannot fill
# the disk before the archive is even opened. Callers can pass a lower cap in
# tests; production code should keep this default until a measured APK set
# shows it is too small.
MAX_APK_BYTES = 32 * 1024 * 1024

# A 32 MiB archive with more than 5,000 members averages under about 6 KiB
# compressed per member. Ordinary apps sit far below this. The cap bounds how
# much central-directory work one upload can force.
MAX_ENTRY_COUNT = 5_000

# One member may declare up to 64 MiB uncompressed: twice the upload cap, so a
# deflated classes.dex or resources.arsc can expand modestly, and a single
# member cannot declare a multi-hundred-megabyte payload.
MAX_ENTRY_UNCOMPRESSED_BYTES = 64 * 1024 * 1024

# The sum of declared uncompressed sizes stops at 128 MiB, four times the
# upload cap. Many mildly compressed members cannot add up without a bound
# even when each one is under the per-entry cap.
MAX_TOTAL_UNCOMPRESSED_BYTES = 128 * 1024 * 1024

# Reject when declared uncompressed size is greater than compressed size times
# this value. Normal deflate of DEX, XML, and images is usually well under
# 10:1. Classic zip bombs are thousands-to-one or worse. 100:1 leaves room for
# highly compressible text and still rejects bomb ratios. Compared with
# integers: uncompressed > compressed * MAX_COMPRESSION_RATIO.
MAX_COMPRESSION_RATIO = 100

# Android resource paths are short. A 1 KiB name is already far beyond normal
# APK layout and is enough room for a path that exists only to waste parser work.
MAX_ENTRY_NAME_BYTES = 1024


@dataclass(frozen=True)
class ApkContainerLimits:
    """Configurable container budgets. Defaults are the M4-T02 production values."""

    max_apk_bytes: int = MAX_APK_BYTES
    max_entries: int = MAX_ENTRY_COUNT
    max_entry_uncompressed_bytes: int = MAX_ENTRY_UNCOMPRESSED_BYTES
    max_total_uncompressed_bytes: int = MAX_TOTAL_UNCOMPRESSED_BYTES
    max_compression_ratio: int = MAX_COMPRESSION_RATIO
    max_entry_name_bytes: int = MAX_ENTRY_NAME_BYTES

    def __post_init__(self) -> None:
        values = (
            self.max_apk_bytes,
            self.max_entries,
            self.max_entry_uncompressed_bytes,
            self.max_total_uncompressed_bytes,
            self.max_compression_ratio,
            self.max_entry_name_bytes,
        )
        if any(not isinstance(value, int) or value < 1 for value in values):
            raise ValueError("APK container limits must be positive integers.")


@dataclass(frozen=True)
class ApkContainerValidation:
    """Facts observed from the ZIP container.

    ``archive_path`` points at the temporary file only while
    ``ApkContainerGate.validate`` is open. The gate deletes that file when the
    block ends. Do not store the path.
    """

    size_bytes: int
    sha256: str
    entry_count: int
    declared_uncompressed_bytes: int
    manifest_name: str
    archive_path: Path
