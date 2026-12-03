"""Tiny binary AndroidManifest fixtures for M4-T03.

Androguard 4.1.4 reads compiled Android binary XML, not plain XML. This module
writes that binary form directly so tests do not need the Android SDK, aapt,
apktool, or a downloaded APK. The archives are generated in memory and are not
installable applications.

Nothing here is a production parser. The writer exists only so tests can feed
the pinned Androguard 4.1.4 APIs a manifest those APIs understand.
"""

from __future__ import annotations

import io
import struct
import zipfile
from dataclasses import dataclass, field

ANDROID_URI = "http://schemas.android.com/apk/res/android"

# Attribute resource IDs from the Android public resource table that
# Androguard 4.1.4 ships. The writer uses them so attribute names resolve
# through the same resource map the parser consults.
_ATTR_IDS = {
    "label": 0x01010001,
    "name": 0x01010003,
    "permission": 0x01010006,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "authorities": 0x01010018,
    "mimeType": 0x01010026,
    "scheme": 0x01010027,
    "host": 0x01010028,
    "port": 0x01010029,
    "path": 0x0101002A,
    "pathPrefix": 0x0101002B,
    "pathPattern": 0x0101002C,
    "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270,
    "maxSdkVersion": 0x01010271,
    "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC,
    "networkSecurityConfig": 0x01010527,
    "enabled": 0x0101000E,
    "grantUriPermissions": 0x0101001B,
    "readPermission": 0x01010007,
    "writePermission": 0x01010008,
}

_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_BOOLEAN = 0x12
_NO_NAMESPACE = 0xFFFFFFFF


@dataclass
class Attr:
    name: str
    kind: str
    value: str | int
    namespaced: bool = True


@dataclass
class Node:
    name: str
    attrs: list[Attr] = field(default_factory=list)
    children: list[Node] = field(default_factory=list)


class _Pool:
    def __init__(self) -> None:
        self.strings: list[str] = []
        self._index: dict[str, int] = {}

    def intern(self, value: str) -> int:
        index = self._index.get(value)
        if index is None:
            index = len(self.strings)
            self._index[value] = index
            self.strings.append(value)
        return index


def _utf16(value: str) -> bytes:
    encoded = value.encode("utf-16le")
    units = len(encoded) // 2
    if units >= 0x8000:
        raise ValueError("Fixture string is too long for a single UTF-16 length.")
    return struct.pack("<H", units) + encoded + b"\x00\x00"


def _string_pool(strings: list[str]) -> bytes:
    parts: list[bytes] = []
    offsets: list[int] = []
    cursor = 0
    for value in strings:
        offsets.append(cursor)
        encoded = _utf16(value)
        parts.append(encoded)
        cursor += len(encoded)
    blob = b"".join(parts)
    blob += b"\x00" * ((4 - (len(blob) % 4)) % 4)
    strings_offset = 28 + 4 * len(strings)
    chunk_size = strings_offset + len(blob)
    header = struct.pack(
        "<HHIIIIII",
        0x0001,
        28,
        chunk_size,
        len(strings),
        0,
        0,
        strings_offset,
        0,
    )
    return header + b"".join(struct.pack("<I", offset) for offset in offsets) + blob


def _resource_map(strings: list[str]) -> bytes:
    body = b"".join(struct.pack("<I", _ATTR_IDS.get(value, 0)) for value in strings)
    return struct.pack("<HHI", 0x0180, 8, 8 + len(body)) + body


def _xml_chunk(chunk_type: int, body: bytes) -> bytes:
    size = 16 + len(body)
    header = struct.pack("<HHIII", chunk_type, 0x10, size, 1, _NO_NAMESPACE)
    return header + body


def _attribute(pool: _Pool, uri_index: int, attr: Attr) -> bytes:
    name_index = pool.intern(attr.name)
    namespace = uri_index if attr.namespaced else _NO_NAMESPACE
    if attr.kind == "string":
        value_index = pool.intern(str(attr.value))
        value_type = _TYPE_STRING
        data = value_index
        raw = value_index
    elif attr.kind == "int":
        value_type = _TYPE_INT_DEC
        data = int(attr.value)
        raw = _NO_NAMESPACE
    elif attr.kind == "bool":
        value_type = _TYPE_INT_BOOLEAN
        data = _NO_NAMESPACE if attr.value else 0
        raw = _NO_NAMESPACE
    elif attr.kind == "reference":
        value_type = _TYPE_REFERENCE
        data = int(attr.value)
        raw = _NO_NAMESPACE
    else:
        raise ValueError(f"Unsupported fixture attribute kind: {attr.kind}")
    typed = (value_type << 24) | 8
    return struct.pack("<IIIII", namespace, name_index, raw, typed, data)


def _start_element(pool: _Pool, uri_index: int, node: Node) -> bytes:
    attributes = b"".join(_attribute(pool, uri_index, attr) for attr in node.attrs)
    body = struct.pack("<II", _NO_NAMESPACE, pool.intern(node.name))
    body += struct.pack("<HHHHHH", 20, 20, len(node.attrs), 0, 0, 0)
    body += attributes
    return _xml_chunk(0x0102, body)


def _end_element(pool: _Pool, node: Node) -> bytes:
    body = struct.pack("<II", _NO_NAMESPACE, pool.intern(node.name))
    return _xml_chunk(0x0103, body)


def _emit(pool: _Pool, uri_index: int, node: Node) -> bytes:
    chunks = [_start_element(pool, uri_index, node)]
    for child in node.children:
        chunks.append(_emit(pool, uri_index, child))
    chunks.append(_end_element(pool, node))
    return b"".join(chunks)


def _collect(pool: _Pool, node: Node) -> None:
    pool.intern(node.name)
    for attr in node.attrs:
        pool.intern(attr.name)
        if attr.kind == "string":
            pool.intern(str(attr.value))
    for child in node.children:
        _collect(pool, child)


def compile_manifest(root: Node) -> bytes:
    """Compile one manifest element tree to Android binary XML."""
    pool = _Pool()
    prefix_index = pool.intern("android")
    uri_index = pool.intern(ANDROID_URI)
    _collect(pool, root)
    nodes = b"".join(
        [
            _xml_chunk(0x0100, struct.pack("<II", prefix_index, uri_index)),
            _emit(pool, uri_index, root),
            _xml_chunk(0x0101, struct.pack("<II", prefix_index, uri_index)),
        ]
    )
    payload = _string_pool(pool.strings) + _resource_map(pool.strings) + nodes
    return struct.pack("<HHI", 0x0003, 8, 8 + len(payload)) + payload


def zip_archive(entries: list[tuple[str, bytes]]) -> bytes:
    """Store entries in declaration order. Names are the ZIP names."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, payload in entries:
            archive.writestr(name, payload)
    return buffer.getvalue()


def manifest_archive(manifest: bytes, extra: list[tuple[str, bytes]] | None = None) -> bytes:
    entries = [("AndroidManifest.xml", manifest)]
    if extra:
        entries.extend(extra)
    return zip_archive(entries)


def full_manifest_tree() -> Node:
    """A manifest that declares the fields M4-T03 extracts, and omits maxSdkVersion."""
    main = "com.example.privacylens.MainActivity"
    hidden = "com.example.privacylens.HiddenActivity"
    return Node(
        "manifest",
        [
            Attr("package", "string", "com.example.privacylens", namespaced=False),
            Attr("versionCode", "int", 7),
            Attr("versionName", "string", "1.2.3"),
        ],
        [
            Node(
                "uses-permission",
                [Attr("name", "string", "android.permission.INTERNET")],
            ),
            Node(
                "uses-permission",
                [Attr("name", "string", "android.permission.INTERNET")],
            ),
            Node(
                "uses-permission",
                [Attr("name", "string", "android.permission.CAMERA")],
            ),
            Node(
                "uses-sdk",
                [
                    Attr("minSdkVersion", "int", 21),
                    Attr("targetSdkVersion", "int", 34),
                ],
            ),
            Node(
                "application",
                [
                    Attr("label", "string", "Privacy Lens"),
                    Attr("debuggable", "bool", True),
                    Attr("allowBackup", "bool", False),
                    Attr("usesCleartextTraffic", "bool", True),
                    Attr("networkSecurityConfig", "reference", 0x7F140001),
                ],
                [
                    Node(
                        "activity",
                        [
                            Attr("name", "string", main),
                            Attr("exported", "bool", True),
                        ],
                        [
                            Node(
                                "intent-filter",
                                children=[
                                    Node(
                                        "action",
                                        [Attr("name", "string", "android.intent.action.MAIN")],
                                    ),
                                    Node(
                                        "category",
                                        [Attr("name", "string", "android.intent.category.LAUNCHER")],
                                    ),
                                    Node(
                                        "data",
                                        [
                                            Attr("scheme", "string", "https"),
                                            Attr("host", "string", "example.test"),
                                        ],
                                    ),
                                ],
                            )
                        ],
                    ),
                    Node(
                        "activity",
                        [Attr("name", "string", hidden)],
                    ),
                    Node(
                        "service",
                        [
                            Attr("name", "string", "com.example.privacylens.SyncService"),
                            Attr("exported", "bool", False),
                            Attr("permission", "string", "android.permission.BIND_JOB_SERVICE"),
                        ],
                    ),
                    Node(
                        "receiver",
                        [
                            Attr("name", "string", "com.example.privacylens.BootReceiver"),
                            Attr("exported", "bool", True),
                        ],
                        [
                            Node(
                                "intent-filter",
                                children=[
                                    Node(
                                        "action",
                                        [Attr("name", "string", "android.intent.action.BOOT_COMPLETED")],
                                    )
                                ],
                            )
                        ],
                    ),
                    Node(
                        "provider",
                        [
                            Attr("name", "string", "com.example.privacylens.NoteProvider"),
                            Attr("exported", "bool", False),
                            Attr("authorities", "string", "com.example.privacylens.notes"),
                        ],
                    ),
                ],
            ),
        ],
    )


def sparse_manifest_tree() -> Node:
    """Package only. Optional manifest attributes are omitted on purpose."""
    return Node(
        "manifest",
        [Attr("package", "string", "com.example.sparse", namespaced=False)],
    )


def full_manifest_apk() -> bytes:
    return manifest_archive(compile_manifest(full_manifest_tree()))


def sparse_manifest_apk() -> bytes:
    return manifest_archive(compile_manifest(sparse_manifest_tree()))


def malformed_manifest_apk() -> bytes:
    """A ZIP the container gate accepts. The manifest entry is not binary XML."""
    return manifest_archive(b"this is not an android binary manifest")


def v1_signature_entries(signature_file: bytes, signature_block: bytes) -> list[tuple[str, bytes]]:
    """JAR-signature filenames Androguard 4.1.4 detects. Digests are not claimed valid."""
    return [
        ("META-INF/CERT.SF", signature_file),
        ("META-INF/CERT.RSA", signature_block),
    ]


def signed_v1_apk() -> tuple[bytes, object]:
    """Sparse manifest plus a detached PKCS#7 signature over the `.SF` bytes.

    The certificate is generated in the test process. Androguard 4.1.4 will
    return it only after its v1 helper checks that PKCS#7 against `CERT.SF`.
    This does not make the archive a verified APK: entry digests are not
    signed, and the certificate is not a trust anchor.
    """
    from datetime import datetime, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization.pkcs7 import PKCS7Options, PKCS7SignatureBuilder
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "PrivacyLens Test"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PrivacyLens"),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(0xA11CE)
        .not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2034, 1, 1, tzinfo=timezone.utc))
        .sign(key, hashes.SHA256())
    )
    signature_file = b"Signature-Version: 1.0\r\nCreated-By: PrivacyLens test fixture\r\n"
    signature_block = (
        PKCS7SignatureBuilder()
        .set_data(signature_file)
        .add_signer(certificate, key, hashes.SHA256())
        .sign(
            serialization.Encoding.DER,
            [PKCS7Options.DetachedSignature, PKCS7Options.NoAttributes],
        )
    )
    archive = manifest_archive(
        compile_manifest(sparse_manifest_tree()),
        v1_signature_entries(signature_file, signature_block),
    )
    return archive, certificate


def unreadable_certificate_apk() -> bytes:
    """A v1 filename pair whose contents are not a certificate."""
    return manifest_archive(
        compile_manifest(sparse_manifest_tree()),
        v1_signature_entries(b"not a signature file", b"not a pkcs7"),
    )
