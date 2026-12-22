"""API set schema (version 6) parsing."""

from __future__ import annotations

import os
import struct
import sys

import pytest

from _pe_factory import SectionSpec, build_pe
from pe_rebuilder.core.apiset import api_set_key, is_api_set_name, parse_api_set_schema, parse_api_set_section
from pe_rebuilder.core.errors import ParseError

SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
"""Read when the module is imported: during the tests SystemRoot points at an empty directory (conftest)."""


def schema(contracts, *, version=6, size=None, count=None, value_count=None, odd=False):
    """A version 6 schema: ``contracts`` are (name, [(importer, host), ...])."""
    strings = bytearray()
    entries = []
    values_blob = bytearray()
    header_size = 28
    entry_size = 24 * len(contracts)

    def string(text):
        raw = text.encode("utf-16-le")
        offset = len(strings)
        strings.extend(raw)
        return offset, len(raw)

    plan = []
    for name, hosts in contracts:
        name_offset, name_length = string(name)
        hashed = name.rfind("-") * 2 if "-" in name else name_length
        encoded = []
        for importer, host in hosts:
            importer_offset, importer_length = string(importer) if importer else (0, 0)
            host_offset, host_length = string(host) if host else (0, 0)
            encoded.append((importer_offset, importer_length, host_offset, host_length))
        plan.append((name_offset, name_length, hashed, encoded))
    values_start = header_size + entry_size
    value_total = sum(len(encoded) for *_, encoded in plan)
    strings_start = values_start + 20 * value_total
    position = values_start
    for name_offset, name_length, hashed, encoded in plan:
        entries.append(
            struct.pack(
                "<6I", 0, strings_start + name_offset, name_length + (1 if odd else 0), hashed, position,
                value_count if value_count is not None else len(encoded),
            )
        )
        for importer_offset, importer_length, host_offset, host_length in encoded:
            values_blob += struct.pack(
                "<5I", 0, strings_start + importer_offset if importer_length else 0, importer_length,
                strings_start + host_offset if host_length else 0, host_length,
            )
            position += 20
    body = b"".join(entries) + bytes(values_blob) + bytes(strings)
    total = header_size + len(body)
    header = struct.pack(
        "<7I", version, total if size is None else size, 0, len(contracts) if count is None else count, header_size, 0, 0
    )
    return header + body


CONTRACTS = [
    ("api-ms-win-core-synch-l1-2-0", [("", "kernelbase.dll")]),
    ("api-ms-win-crt-runtime-l1-1-0", [("", "ucrtbase.dll")]),
    ("ext-ms-win-ntuser-window-l1-1-4", [("kernel32.dll", "user32.dll"), ("", "win32u.dll")]),
    ("api-ms-win-only-importer-l1-1-0", [("app.exe", "special.dll")]),
    ("api-ms-win-unhosted-l1-1-0", [("", "")]),
]


def test_parse_schema_v6():
    table = parse_api_set_schema(schema(CONTRACTS))
    assert table == {
        "api-ms-win-core-synch-l1-2": "kernelbase.dll",
        "api-ms-win-crt-runtime-l1-1": "ucrtbase.dll",
        "ext-ms-win-ntuser-window-l1-1": "win32u.dll",  # the default host, not the per-importer one
        "api-ms-win-only-importer-l1-1": "special.dll",
    }
    assert table[api_set_key("API-MS-Win-Core-Synch-L1-2-1.dll")] == "kernelbase.dll"


def test_keys_and_names():
    assert api_set_key("C:\\Windows\\api-ms-win-core-file-l1-2-4.dll") == "api-ms-win-core-file-l1-2"
    assert api_set_key("api-ms-win-core-file-l1-2-x") == "api-ms-win-core-file-l1-2-x"
    assert api_set_key("kernel32") == "kernel32"
    assert is_api_set_name("EXT-MS-win-x.dll") and is_api_set_name("api-ms-y")
    assert not is_api_set_name("kernel32.dll")


@pytest.mark.parametrize(
    "data, message",
    [
        (schema(CONTRACTS, version=4), "version 4"),
        (schema(CONTRACTS, size=10), "claims"),
        (schema(CONTRACTS, size=1 << 20), "claims"),
        (schema(CONTRACTS, count=0x10001), "limit"),
        (schema(CONTRACTS, count=50), "outside|hosts|length"),  # entries read from the strings
        (schema(CONTRACTS, odd=True), "invalid length"),
        (schema(CONTRACTS, value_count=65), "hosts"),
        (b"\x06\x00", "outside"),
    ],
)
def test_malformed_schemas(data, message):
    with pytest.raises(ParseError, match=message):
        parse_api_set_schema(data)


def _shared_schema(count: int, values: int) -> bytes:
    """``count`` contracts that all share one name and one table of ``values``
    hosts (overlapping offsets are legal): a schema that is small but costs a
    lot to parse."""
    name = "api-ms-win-core-x-l1-1-0".encode("utf-16-le")
    host = "kernelbase.dll".encode("utf-16-le")
    entry_offset = 28
    values_offset = entry_offset + 24 * count
    name_offset = values_offset + 20 * values
    host_offset = name_offset + len(name)
    size = host_offset + len(host)
    data = bytearray(size)
    struct.pack_into("<7I", data, 0, 6, size, 0, count, entry_offset, 0, 0)
    data[entry_offset:values_offset] = struct.pack("<6I", 0, name_offset, len(name), len(name) - 4, values_offset, values) * count
    data[values_offset:name_offset] = struct.pack("<5I", 0, 0, 0, host_offset, len(host)) * values
    data[name_offset:] = name + host
    return bytes(data)


def test_the_total_number_of_hosts_is_bounded():
    import time

    from pe_rebuilder.core.apiset import MAX_API_SET_VALUES

    started = time.monotonic()
    with pytest.raises(ParseError, match=f"more than {MAX_API_SET_VALUES} hosts"):
        parse_api_set_schema(_shared_schema(0x10000, 64))  # 4M hosts through overlapping offsets
    if os.environ.get("PE_REBUILDER_PERF"):
        assert time.monotonic() - started < 30
    assert MAX_API_SET_VALUES == 4 * 0x10000
    # A schema of a realistic size still parses.
    assert parse_api_set_schema(_shared_schema(2000, 2)) == {"api-ms-win-core-x-l1-1": "kernelbase.dll"}


def test_parse_from_a_pe_section():
    built = build_pe(dll=True, sections=[SectionSpec(".apiset", schema(CONTRACTS), 0, 0x40000040)], with_reloc=False)
    assert parse_api_set_section(built.data)["api-ms-win-crt-runtime-l1-1"] == "ucrtbase.dll"
    other = build_pe(dll=True, sections=[SectionSpec(".rdata", b"x", 0, 0x40000040)], with_reloc=False)
    with pytest.raises(ParseError, match="no .apiset"):
        parse_api_set_section(other.data)


@pytest.mark.skipif(not os.environ.get("PE_REBUILDER_REAL_BINARIES"), reason="opt-in: parses uncontrolled system binaries")
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_the_schema_of_this_computer():
    path = os.path.join(SYSTEM_ROOT, "System32", "apisetschema.dll")
    if not os.path.isfile(path):
        pytest.skip("apisetschema.dll is missing")
    with open(path, "rb") as handle:
        table = parse_api_set_section(handle.read())
    assert len(table) > 100
    assert table[api_set_key("api-ms-win-core-synch-l1-2-0.dll")].lower() == "kernelbase.dll"
    assert table[api_set_key("api-ms-win-crt-runtime-l1-1-0.dll")].lower() == "ucrtbase.dll"
