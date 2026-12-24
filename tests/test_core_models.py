from __future__ import annotations

import pytest

from pe_rebuilder.core.errors import BuildError
from pe_rebuilder.core.models import (
    IATEntry,
    decode_name,
    encode_dll_name,
    encode_function_name,
    ordinal_name,
    parse_ordinal_name,
)


@pytest.mark.parametrize(
    "name, expected",
    [("#1", 1), ("#0", 0), ("#65535", 65535), ("#00017", 17), ("#65536", None), ("#", None), ("1", None),
     ("#-1", None), ("#+1", None), ("# 1", None), ("#1a", None), ("#\u0661", None), ("#1234567", None), (5, None)],
)
def test_parse_ordinal_name(name, expected):
    assert parse_ordinal_name(name) == expected


def test_ordinal_round_trip():
    for value in (0, 1, 17, 0xFFFF):
        assert parse_ordinal_name(ordinal_name(value)) == value


def test_names_round_trip_any_bytes():
    for raw in (b"CreateFileW", b"\xff\xfe\x80", "\u540d\u524d".encode("utf-8"), bytes(range(1, 256))):
        assert encode_function_name(decode_name(raw)) == raw


@pytest.mark.parametrize("bad", ["", "a\x00b", "x" * 4097, 7, None, "\ud800"])
def test_invalid_function_names(bad):
    with pytest.raises(BuildError):
        encode_function_name(bad)


@pytest.mark.parametrize("bad", ["", "C:\\kernel32.dll", "dir/user32.dll", "a:b.dll", "x" * 256, "a\x00.dll"])
def test_invalid_dll_names(bad):
    with pytest.raises(BuildError):
        encode_dll_name(bad)


def test_dll_name_ok():
    assert encode_dll_name("KERNEL32.dll") == b"KERNEL32.dll"
    assert encode_dll_name("x" * 255) == b"x" * 255


def test_iat_entry_comparison_ignores_address():
    a = IATEntry(0x1000, "k.dll", "f", address=1)
    b = IATEntry(0x1000, "k.dll", "f", address=2)
    assert a == b
    assert sorted([IATEntry(8, "a", "b"), IATEntry(4, "a", "b")])[0].rva == 4
    assert IATEntry(4, "a.dll", "#3").ordinal == 3
    assert IATEntry(4, "a.dll", "#3").is_ordinal
    assert not IATEntry(4, "a.dll", "f").is_ordinal
    assert IATEntry(4, "a.dll", "f").display_name == "a.dll!f"
