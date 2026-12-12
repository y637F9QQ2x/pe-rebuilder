"""The Windows API set schema (``ApiSetMap``, schema version 6).

Programs import from API set contracts such as
``api-ms-win-core-synch-l1-2-0.dll``, which the loader redirects to a host DLL
(kernelbase.dll for that one).  The schema lives in the ``.apiset`` section of
``apisetschema.dll`` and, mapped into every process, at ``PEB->ApiSetMap``.

Layout of version 6 (Windows 10 and later; all offsets are relative to the
start of the schema, strings are UTF-16LE without terminator)::

    API_SET_NAMESPACE   Version, Size, Flags, Count, EntryOffset, HashOffset, HashFactor
    entry (24 bytes)    Flags, NameOffset, NameLength, HashedLength, ValueOffset, ValueCount
    value (20 bytes)    Flags, NameOffset, NameLength, ValueOffset, ValueLength

A contract is looked up by the part of its name before the last hyphen (the
"hashed" length), so ``api-ms-win-core-synch-l1-2-0`` and
``api-ms-win-core-synch-l1-2-1`` resolve to the same entry.
"""

from __future__ import annotations

import struct

from .byte_reader import Buffer, ByteReader
from .errors import ParseError
from .pe_parser import effective_raw_offset, parse_pe_header

__all__ = [
    "API_SET_PREFIXES",
    "MAX_API_SET_ENTRIES",
    "MAX_API_SET_VALUES",
    "api_set_key",
    "is_api_set_name",
    "parse_api_set_schema",
    "parse_api_set_section",
]

API_SET_PREFIXES = ("api-ms-", "ext-ms-")
MAX_API_SET_ENTRIES = 0x10000
MAX_API_SET_VALUES = 4 * MAX_API_SET_ENTRIES
"""Most host entries (values) of all contracts together; real schemas have a
few thousand."""
_MAX_VALUES = 64
_MAX_STRING_BYTES = 1024
_NAMESPACE = struct.Struct("<7I")
_ENTRY = struct.Struct("<6I")
_VALUE = struct.Struct("<5I")


def _base_name(name: object) -> str:
    base = str(name).replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    return base[:-4] if base.endswith(".dll") else base


def is_api_set_name(name: object) -> bool:
    """True for ``api-ms-*`` and ``ext-ms-*`` names (with or without ``.dll``)."""
    return _base_name(name).startswith(API_SET_PREFIXES)


def api_set_key(name: object) -> str:
    """Lookup key of an API set contract: lower case, without directory and
    ``.dll``, and without the last ``-<number>`` component."""
    base = _base_name(name)
    head, dash, tail = base.rpartition("-")
    if dash and head and tail.isdigit():
        return head
    return base


def _utf16(reader: ByteReader, offset: int, length: int) -> str:
    if length % 2 or length > _MAX_STRING_BYTES:
        raise ParseError(f"API set string at {offset:#x} has an invalid length {length}")
    return reader.bytes_at(offset, length).decode("utf-16-le", errors="replace")


def parse_api_set_schema(data: Buffer) -> dict[str, str]:
    """``{contract key: host DLL}`` from a version 6 schema (see the module
    docstring; keys are :func:`api_set_key` values).  Contracts without a
    host are left out.  Raises :class:`ParseError` for anything else."""
    reader = ByteReader(data)
    version, size, _flags, count, entry_offset, _hash_offset, _factor = reader.unpack(_NAMESPACE, 0)
    if version != 6:
        raise ParseError(f"API set schema version {version} is not supported (only version 6)")
    if size > len(reader) or size < _NAMESPACE.size:
        raise ParseError(f"the API set schema claims {size:#x} bytes but {len(reader):#x} are available")
    if count > MAX_API_SET_ENTRIES:
        raise ParseError(f"the API set schema lists {count} contracts; the limit is {MAX_API_SET_ENTRIES}")
    reader = ByteReader(reader.bytes_at(0, size))
    result: dict[str, str] = {}
    total_values = 0
    for index in range(count):
        _eflags, name_offset, name_length, hashed_length, value_offset, value_count = reader.unpack(
            _ENTRY, entry_offset + index * _ENTRY.size
        )
        name = _utf16(reader, name_offset, name_length)
        hashed = _utf16(reader, name_offset, hashed_length) if 0 < hashed_length <= name_length else name
        if value_count > _MAX_VALUES:
            raise ParseError(f"API set contract {name!r} has {value_count} hosts; the limit is {_MAX_VALUES}")
        total_values += value_count
        if total_values > MAX_API_SET_VALUES:
            raise ParseError(f"the API set schema lists more than {MAX_API_SET_VALUES} hosts")
        default = ""
        first = ""
        for position in range(value_count):
            _vflags, importer_offset, importer_length, host_offset, host_length = reader.unpack(
                _VALUE, value_offset + position * _VALUE.size
            )
            host = _utf16(reader, host_offset, host_length) if host_length else ""
            if not host:
                continue
            if not first:
                first = host
            if importer_length == 0 and not default:
                default = host
        host = default or first
        if host:
            result[hashed.lower()] = host
    return result


def parse_api_set_section(file_data: Buffer) -> dict[str, str]:
    """Parse the ``.apiset`` section of an ``apisetschema.dll`` file."""
    header = parse_pe_header(file_data)
    for section in header.sections:
        if section.name == ".apiset":
            reader = ByteReader(file_data)
            offset = effective_raw_offset(section, header.file_alignment)
            length = min(section.raw_size, max(0, len(reader) - offset))
            return parse_api_set_schema(reader.bytes_at(offset, length))
    raise ParseError("the file has no .apiset section")
