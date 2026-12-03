"""Minimal DEX bytes for tests.

The files name classes and nothing else: no methods, no bytecode, and no
string pool beyond the class descriptors and ``Ljava/lang/Object;``. Androguard
4.1.4 can read those names. The bytes are not an installable application.
"""

from __future__ import annotations

import hashlib
import struct
import zlib

_NO_INDEX = 0xFFFFFFFF
_PUBLIC = 0x0001


def _mutf8_item(value: str) -> bytes:
    encoded = value.encode("ascii")
    if len(encoded) > 127:
        raise ValueError("Synthetic DEX strings stay within one ULEB128 byte.")
    return bytes([len(encoded)]) + encoded + b"\x00"


def build_dex(class_descriptors: list[str]) -> bytes:
    """Build a checksum-valid DEX whose class_def items use these descriptors."""
    if not class_descriptors:
        raise ValueError("A synthetic DEX needs at least one class.")
    for name in class_descriptors:
        if not isinstance(name, str) or not name.startswith("L") or not name.endswith(";"):
            raise ValueError("Class descriptors must use the L...; form.")
    strings = ["Ljava/lang/Object;", *class_descriptors]
    blobs = [_mutf8_item(item) for item in strings]

    header_size = 0x70
    string_ids_off = header_size
    string_ids_size = len(strings)
    type_ids_size = len(strings)
    type_ids_off = string_ids_off + string_ids_size * 4
    class_defs_size = len(class_descriptors)
    class_defs_off = type_ids_off + type_ids_size * 4
    string_data_off = class_defs_off + class_defs_size * 32
    string_offsets: list[int] = []
    cursor = string_data_off
    for blob in blobs:
        string_offsets.append(cursor)
        cursor += len(blob)
    map_off = (cursor + 3) & ~3

    map_items = (
        (0x0000, 1, 0),
        (0x0001, string_ids_size, string_ids_off),
        (0x0002, type_ids_size, type_ids_off),
        (0x0006, class_defs_size, class_defs_off),
        (0x2002, string_ids_size, string_data_off),
        (0x1000, 1, map_off),
    )
    map_body = struct.pack("<I", len(map_items))
    for item_type, size, offset in map_items:
        map_body += struct.pack("<HHII", item_type, 0, size, offset)

    data_off = string_data_off
    raw_end = map_off + len(map_body)
    padding = (4 - ((raw_end - data_off) % 4)) % 4
    file_size = raw_end + padding
    data_size = file_size - data_off

    parts = bytearray(file_size)
    for index, offset in enumerate(string_offsets):
        struct.pack_into("<I", parts, string_ids_off + index * 4, offset)
    for index in range(type_ids_size):
        struct.pack_into("<I", parts, type_ids_off + index * 4, index)
    for index in range(class_defs_size):
        struct.pack_into(
            "<8I",
            parts,
            class_defs_off + index * 32,
            index + 1,
            _PUBLIC,
            0,
            0,
            _NO_INDEX,
            0,
            0,
            0,
        )
    parts[string_data_off:cursor] = b"".join(blobs)
    parts[map_off : map_off + len(map_body)] = map_body

    parts[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", parts, 32, file_size)
    struct.pack_into("<I", parts, 36, header_size)
    struct.pack_into("<I", parts, 40, 0x12345678)
    struct.pack_into("<I", parts, 52, map_off)
    struct.pack_into("<I", parts, 56, string_ids_size)
    struct.pack_into("<I", parts, 60, string_ids_off)
    struct.pack_into("<I", parts, 64, type_ids_size)
    struct.pack_into("<I", parts, 68, type_ids_off)
    struct.pack_into("<I", parts, 96, class_defs_size)
    struct.pack_into("<I", parts, 100, class_defs_off)
    struct.pack_into("<I", parts, 104, data_size)
    struct.pack_into("<I", parts, 108, data_off)

    parts[12:32] = hashlib.sha1(parts[32:]).digest()
    struct.pack_into("<I", parts, 8, zlib.adler32(parts[12:]) & 0xFFFFFFFF)
    return bytes(parts)
