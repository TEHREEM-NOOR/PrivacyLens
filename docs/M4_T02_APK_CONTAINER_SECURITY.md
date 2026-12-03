# M4-T02 — APK Container Security Gate

Date: 2026-12-03

This task adds a standard-library ZIP gate for later Android static analysis. It does not parse a manifest, read DEX, detect SDKs, score privacy, or expose an API.

Passing the gate does **not** mean an APK is safe, trustworthy, benign, or a well-formed Android application. It means the bytes are a bounded ZIP container with one exact root-level `AndroidManifest.xml` name and no entry the gate classifies as unsafe.

## Where it lives

| Module | Role |
|---|---|
| `backend/app/apk/gate.py` | Temp-file lifecycle, ZIP checks, bounded CRC reads |
| `backend/app/apk/models.py` | `ApkContainerLimits` and `ApkContainerValidation` |
| `backend/app/apk/exceptions.py` | `ApkContainerRejected` with a stable `error_code` |
| `backend/tests/security/test_apk_container_gate.py` | Generated archives only |

Call `ApkContainerGate.validate(source)` as a context manager. `source` is `bytes` or a binary stream. The method does not take a filename. A `.apk` suffix is never treated as evidence.

There is no route, no database write, and no new dependency. Limits are constructor arguments, not environment settings, so M1 configuration is unchanged. Tests pass a tighter `ApkContainerLimits` when they need a small budget. Production callers should use the defaults below.

## What the gate validates

In order:

1. The upload is non-empty and at most 32 MiB. A `bytes` object over the cap is rejected before it is written. A stream is written until the next chunk would pass the cap, then rejected.
2. The file starts with the ZIP local-file signature `PK\x03\x04`. An end-of-central-directory-only archive and a spanned archive are rejected. The client filename is not read.
3. `zipfile.ZipFile` can read the central directory. `BadZipFile` and `LargeZipFile` become `corrupt_archive`.
4. Entry count, raw entry names, encryption flags, compression methods, declared sizes, header offsets, and duplicate names are checked from central-directory metadata **before** member bytes are inflated.
5. Exactly one entry is named `AndroidManifest.xml` at the archive root. A copy under another directory, a second copy, or a different capitalization is rejected.
6. Each non-directory member is read in 64 KiB chunks, up to its declared uncompressed size, so a bad CRC becomes `corrupt_archive`. Those bytes are discarded. Nothing is extracted to disk.

Entry names are taken from `ZipInfo.orig_filename`, which is the central-directory string before `zipfile` strips a NUL or, on Windows, rewrites `\`. If that raw string differs from the sanitized `filename`, the entry is rejected. The same rules run on Windows and Linux because they do not call `Path.resolve()` and they do not convert `\` to `/`.

## File and archive limits

Defaults in `ApkContainerLimits`:

| Limit | Value | Why |
|---|---|---|
| Upload size | 32 MiB | Required cap. Large enough for many small and mid-size APKs. Small enough that one request cannot fill the disk before the archive is opened. |
| Entry count | 5,000 | A 32 MiB archive with more members averages under about 6 KiB compressed each. Ordinary apps are well below this. The cap bounds central-directory work. |
| One entry, declared uncompressed | 64 MiB | Twice the upload cap. A deflated `classes.dex` or `resources.arsc` may expand modestly. One member cannot declare a multi-hundred-megabyte payload. |
| All entries, declared uncompressed | 128 MiB | Four times the upload cap. Many mildly compressed members still have a sum. |
| Compression ratio | 100:1 | Reject when `uncompressed > compressed * 100`. Normal deflate of DEX, XML, and images is usually under 10:1. Zip bombs are typically thousands-to-one. A ratio of exactly 100 is allowed. |
| Entry name | 1,024 bytes (UTF-8) | Android resource paths are short. Longer names only increase parser work. |

Stored entries must report equal compressed and uncompressed sizes. A deflated entry with compressed size 0 and uncompressed size greater than 0 is rejected. A compressed size larger than the whole file is rejected. A local-header offset outside the file is rejected.

Only store (method 0) and deflate (method 8) are accepted. Those are the methods Android uses for APK members.

## Path traversal protections

An entry name is rejected when it contains any of the following:

- `..` or `.` as a path segment, including `assets/../../outside.txt`
- An empty segment (`//`) or an empty name
- A leading `/` (absolute)
- A backslash, including `dir\file.txt` and `..\..\Windows\system.ini`
- A colon, which covers `C:/...`, `C:...`, and NTFS alternate-data-stream names
- A NUL byte
- Any character below U+0020
- A segment that ends with a space or a dot (Windows strips those)
- A Windows device name as a segment stem (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), including `CON.txt`

Names are not joined to a destination directory. The only file created is the temp container itself, from `tempfile.mkstemp`, with prefix `privacylens-apk-` and suffix `.bin`.

## ZIP-bomb protections

Declared uncompressed size, compressed size, and the ratio are read from the central directory before any inflate. An entry over 64 MiB declared, a running sum over 128 MiB, or a ratio over 100:1 is rejected without decompressing that member.

The later CRC read is capped by the declared uncompressed size, which has already passed those checks. Python's deflate reader also stops at that declared size. The gate does not call `extract()` or `extractall()`.

## Temporary-file lifecycle

`validate` is a context manager:

1. `tempfile.mkstemp` creates a private file. The upload name is not used.
2. The body copies at most 32 MiB and hashes those bytes with SHA-256.
3. On success the block receives `ApkContainerValidation`, including `archive_path`.
4. A `finally` clause deletes the file after success, after `ApkContainerRejected`, and after any other exception raised by the gate or by the caller.
5. If deletion itself fails, the gate raises `ApkContainerError` with `error_code=temp_cleanup_failed`.

`archive_path` is valid only inside the `with` block. The APK bytes are not kept after the block ends. They are not written to PostgreSQL.

## Known limitations

- The gate does not understand Android binary XML. A root entry named `AndroidManifest.xml` can contain anything, including an empty payload.
- It does not check `classes.dex`, resources, or a signature block. A ZIP that only contains the manifest name can pass.
- It does not detect malware, packers, or hostile DEX that still fits these size limits.
- Nested ZIP members are not opened.
- Symlink markers in the Unix mode bits of `external_attr` are rejected, but the gate never extracts, so it also never follows links.
- Central-directory metadata can disagree with local headers in ways `zipfile` already accepted. Hostile sizes that `zipfile` reports are bounded by the table above. A parser bug in `zipfile` or `zlib` is outside this gate.
- CRC verification reads up to the declared uncompressed size of entries that already passed the caps (at most 128 MiB total). That read is discarded, but it does cost CPU.
- There is no API quota and no process-wide concurrency cap yet. Those belong with the future upload route.
- `users.retention_days` is unrelated. This gate does not leave a file for that setting to clean up.

## What a pass does not establish

- The file is not proven to be an installable APK.
- The manifest is not proven to be well-formed or to match the app that will run.
- No permission, component, SDK, or network behavior has been observed.
- The signer has not been identified.
- The file has not been executed, and it must not be installed.

## How later M4 tasks should use it

M4-T03 should call `ApkContainerGate.validate` and run Androguard only on `result.archive_path` inside that block, after the gate has yielded. When the block ends, the temp file is already gone. Do not add a second copy of the bytes in the database. Do not send the path to `adb` or any installer.

Suggested shape:

```python
with ApkContainerGate().validate(upload_bytes) as container:
    metadata = parse_manifest(container.archive_path)  # M4-T03, not this task
```

`ApkContainerRejected.error_code` is the stable machine-readable result (`empty_upload`, `file_too_large`, `invalid_signature`, `corrupt_archive`, `unsafe_entry_name`, `missing_manifest`, `manifest_not_at_root`, `duplicate_manifest`, `ambiguous_manifest`, `encrypted_entry`, `too_many_entries`, `entry_too_large`, `uncompressed_too_large`, `compression_ratio_exceeded`, and the other codes in `gate.py`). Messages do not include entry names or file contents.
