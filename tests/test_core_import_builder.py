from __future__ import annotations

import struct

import pytest

from _pe_factory import SCN_CODE, SectionSpec, build_pe
from pe_rebuilder.core.constants import MAX_IMPORT_ENTRIES, ORDINAL_FLAG32, ORDINAL_FLAG64
from pe_rebuilder.core.errors import BuildError, ParseError
from pe_rebuilder.core.import_builder import (
    ImportTable,
    build_import_directory,
    build_import_table,
    describe_import_section,
    group_entries,
    parse_import_descriptors,
    parse_import_directory,
    parse_imports,
)
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.space import RegionSpace

SECTION = 0x6000


def _entries(pointer_size: int = 8) -> list[IATEntry]:
    base = 0x2000
    return [
        IATEntry(base + 0 * pointer_size, "KERNEL32.dll", "CreateFileW"),
        IATEntry(base + 1 * pointer_size, "KERNEL32.dll", "CloseHandle"),
        IATEntry(base + 2 * pointer_size, "KERNEL32.dll", "#17"),
        # slot 3 is the NULL separator
        IATEntry(base + 4 * pointer_size, "USER32.dll", "MessageBoxW"),
        IATEntry(base + 5 * pointer_size, "ntdll.dll", "RtlGetVersion"),  # module change without a NULL
        IATEntry(base + 7 * pointer_size, "KERNEL32.dll", "CreateFileW"),  # same function again
    ]


def _space(table: ImportTable) -> RegionSpace:
    return RegionSpace([(table.section_rva, len(table.data), table.data)])


def test_known_layout_of_a_single_import():
    """Byte-exact layout derived from the PE specification rules the builder follows."""
    table = build_import_table([IATEntry(0x2000, "KERNEL32.dll", "Sleep")], 0x3000, pointer_size=8)
    expected = bytearray(0x200)
    struct.pack_into("<IIIII", expected, 0, 0x3028, 0, 0, 0x3040, 0x2000)  # descriptor, then a NULL one
    struct.pack_into("<QQ", expected, 0x28, 0x3038, 0)  # Import Lookup Table
    expected[0x38:0x40] = b"\x00\x00Sleep\x00"  # hint 0 + name
    expected[0x40:0x4D] = b"KERNEL32.dll\x00"
    assert table.data == bytes(expected)
    assert table.directory_rva == 0x3000 and table.directory_size == 40
    assert table.iat_rva == 0x2000 and table.iat_size == 8
    assert table.thunks == [(0x2000, 0x3038)]
    assert table.end_rva == 0x3200
    assert build_import_directory([IATEntry(0x2000, "KERNEL32.dll", "Sleep")], 0x3000) == table.data


@pytest.mark.parametrize("pointer_size", [4, 8])
def test_build_then_parse_round_trip(pointer_size):
    entries = _entries(pointer_size)
    table = build_import_table(entries, SECTION, pointer_size=pointer_size)
    parsed = parse_import_directory(_space(table), SECTION, pointer_size)
    assert parsed == sorted(entries)
    assert table.entries == sorted(entries)
    assert [descriptor.module for descriptor in table.descriptors] == [
        "KERNEL32.dll",
        "USER32.dll",
        "ntdll.dll",
        "KERNEL32.dll",
    ]
    assert len(table.data) % 0x200 == 0
    flag = ORDINAL_FLAG64 if pointer_size == 8 else ORDINAL_FLAG32
    thunks = dict(table.thunks)
    assert thunks[0x2000 + 2 * pointer_size] == flag | 17
    # The same function of the same DLL shares one hint/name entry, and the
    # two KERNEL32 descriptors share one name string.
    assert thunks[0x2000] == thunks[0x2000 + 7 * pointer_size]
    assert table.descriptors[0].name_rva == table.descriptors[3].name_rva
    for descriptor in table.descriptors:
        assert SECTION <= descriptor.original_first_thunk < table.end_rva
        assert descriptor.original_first_thunk % pointer_size == 0
        for value in descriptor.thunks:
            if not value & flag:
                assert value % 2 == 0 and SECTION <= value < table.end_rva
    assert table.iat_rva == 0x2000
    assert table.iat_size == 8 * pointer_size


def test_grouping_rules():
    a = IATEntry(0x1000, "a.dll", "x")
    b = IATEntry(0x1008, "A.DLL", "y")
    c = IATEntry(0x1018, "a.dll", "z")
    d = IATEntry(0x1020, "b.dll", "w")
    assert group_entries([d, c, b, a]) == [(a, b), (c,), (d,)]
    assert group_entries([a, IATEntry(0x1004, "a.dll", "q")], 4) == [(a, IATEntry(0x1004, "a.dll", "q"))]
    with pytest.raises(BuildError):
        group_entries([a], 2)


def test_alignment_and_section_padding():
    table = build_import_table([IATEntry(0x1000, "k.dll", "f")], 0x2000, alignment=1)
    assert len(table.data) == 40 + 16 + 4 + 6  # descriptors, ILT, hint + "f\0", "k.dll\0"
    assert len(build_import_table([IATEntry(0x1000, "k.dll", "f")], 0x2000, alignment=0x1000).data) == 0x1000


@pytest.mark.parametrize(
    "entries, section_rva, kwargs, message",
    [
        ([], SECTION, {}, "no IAT entries"),
        ("abc", SECTION, {}, "sequence"),
        ([("x",)], SECTION, {}, "expected IATEntry"),
        ([IATEntry(0x1004, "k.dll", "f")], SECTION, {}, "not aligned"),
        ([IATEntry(0, "k.dll", "f")], SECTION, {}, "out of range"),
        ([IATEntry(0xFFFFFFF8, "k.dll", "f")], SECTION, {}, "out of range"),
        ([IATEntry(True, "k.dll", "f")], SECTION, {}, "out of range"),
        ([IATEntry(0x1000, "k.dll", "f"), IATEntry(0x1000, "k.dll", "g")], SECTION, {}, "two IAT entries"),
        ([IATEntry(0x6008, "k.dll", "f")], SECTION, {}, "inside the new import section"),
        ([IATEntry(0x1000, "", "f")], SECTION, {}, "DLL name"),
        ([IATEntry(0x1000, "c:\\k.dll", "f")], SECTION, {}, "without a path"),
        ([IATEntry(0x1000, "k.dll", "")], SECTION, {}, "function name"),
        ([IATEntry(0x1000, "k.dll", "a\x00")], SECTION, {}, "NUL"),
        ([IATEntry(0x1000, "k.dll", "f")], 0, {}, "section RVA"),
        ([IATEntry(0x1000, "k.dll", "f")], 0x6004, {}, "not aligned"),
        ([IATEntry(0x1000, "k.dll", "f")], 0x80000000, {}, "section RVA"),
        ([IATEntry(0x1000, "k.dll", "f")], 0x7FFFF000, {"alignment": 0x10000}, "beyond RVA"),
        ([IATEntry(0x1000, "k.dll", "f")], SECTION, {"alignment": 3}, "alignment"),
        ([IATEntry(0x1000, "k.dll", "f")], SECTION, {"alignment": 0x20000}, "alignment"),
        ([IATEntry(0x1000, "k.dll", "f")], SECTION, {"pointer_size": 2}, "pointer_size"),
    ],
)
def test_invalid_input(entries, section_rva, kwargs, message):
    with pytest.raises(BuildError, match=message):
        build_import_table(entries, section_rva, **kwargs)


def test_too_many_entries():
    entries = [IATEntry(0x1000 + 8 * index, "k.dll", "f") for index in range(MAX_IMPORT_ENTRIES + 1)]
    with pytest.raises(BuildError, match="exceed"):
        build_import_table(entries, 0x7000000)


def test_too_many_descriptors():
    entries = [IATEntry(0x1000 + 16 * index, f"m{index % 2}.dll", "f") for index in range(4097)]
    with pytest.raises(BuildError, match="descriptors exceed"):
        build_import_table(entries, 0x7000000)


def test_parse_imports_of_an_independently_built_file():
    imports = {"KERNEL32.dll": ["CreateFileW", "#3", "Sleep"], "USER32.dll": ["MessageBoxW"]}
    for pe32_plus in (True, False):
        built = build_pe(pe32_plus=pe32_plus, sections=[SectionSpec(".text", b"\xC3", 0, SCN_CODE)], imports=imports)
        parsed = parse_imports(built.data)
        assert {(entry.module, entry.name): entry.rva for entry in parsed} == built.iat
        assert parse_imports(built.data, mapped=False) == parsed


def test_parse_imports_without_directory():
    built = build_pe(sections=[SectionSpec(".text", b"\xC3", 0, SCN_CODE)])
    assert parse_imports(built.data) == []


def test_lookup_falls_back_to_first_thunk():
    data = bytearray(0x100)
    struct.pack_into("<IIIII", data, 0, 0, 0, 0, 0x1080, 0x1040)  # OriginalFirstThunk = 0
    struct.pack_into("<QQ", data, 0x40, 0x1060, 0)
    data[0x62:0x66] = b"Beep"
    data[0x80:0x86] = b"k.dll\x00"
    space = RegionSpace([(0x1000, 0x100, bytes(data))])
    assert parse_import_directory(space, 0x1000, 8) == [IATEntry(0x1040, "k.dll", "Beep")]
    with pytest.raises(ParseError, match="OriginalFirstThunk"):
        describe_import_section(bytes(data), 0x1000, 8)


def _one_descriptor(name_rva=0x1080, lookup=0x1040, thunk=0x1060, dll=b"k.dll\x00", name=b"Beep\x00") -> bytes:
    data = bytearray(0x100)
    struct.pack_into("<IIIII", data, 0, lookup, 0, 0, name_rva, 0x2000)
    struct.pack_into("<QQ", data, 0x40, thunk, 0)
    data[0x62 : 0x62 + len(name)] = name
    data[0x80 : 0x80 + len(dll)] = dll
    return bytes(data)


@pytest.mark.parametrize(
    "data, message",
    [
        (_one_descriptor(dll=b"\x00"), "empty DLL name"),
        (_one_descriptor(name=b"\x00"), "empty import name"),
        (_one_descriptor(thunk=0x7FFFFFFF + 1), "out of range"),
        (_one_descriptor(name_rva=0x5000), "not mapped"),
        (_one_descriptor(lookup=0x10FC), "past the end"),
    ],
)
def test_malformed_descriptors(data, message):
    with pytest.raises(ParseError, match=message):
        parse_import_directory(RegionSpace([(0x1000, 0x100, data)]), 0x1000, 8)


def test_parse_limits():
    table = build_import_table(_entries(), SECTION)
    with pytest.raises(ParseError, match="import descriptors"):
        parse_import_descriptors(_space(table), SECTION, 8, max_descriptors=2)
    with pytest.raises(ParseError, match="imported functions"):
        parse_import_descriptors(_space(table), SECTION, 8, max_entries=3)
    with pytest.raises(ParseError, match="pointer_size"):
        parse_import_descriptors(_space(table), SECTION, 2)
    with pytest.raises(ParseError):
        parse_import_directory(_space(table), SECTION + len(table.data) - 8, 8)


def test_describe_import_section_round_trip():
    table = build_import_table(_entries(), SECTION)
    described = describe_import_section(table.data, SECTION, 8)
    assert described == table
    with pytest.raises(ParseError, match="no import descriptors"):
        describe_import_section(bytes(0x40), SECTION, 8)


def test_hints_are_written_and_read_back():
    entries = [
        IATEntry(0x3000, "KERNEL32.dll", "CreateFileW", hint=0xCB),
        IATEntry(0x3008, "KERNEL32.dll", "#5", hint=0x77),  # ordinals have no hint/name entry
        IATEntry(0x3010, "KERNEL32.dll", "Bogus", hint=0x10000),  # out of range: written as 0
        IATEntry(0x3018, "KERNEL32.dll", "Flag", hint=True),  # not an integer hint: written as 0
    ]
    table = build_import_table(entries, 0x5000)
    space = RegionSpace([(0x5000, len(table.data), table.data)])
    (descriptor,) = parse_import_descriptors(space, 0x5000, 8)
    assert [(entry.name, entry.hint) for entry in descriptor.entries] == [
        ("CreateFileW", 0xCB), ("#5", 0), ("Bogus", 0), ("Flag", 0),
    ]
    value = table.descriptors[0].thunks[0]
    assert struct.unpack_from("<H", table.data, value - 0x5000)[0] == 0xCB
