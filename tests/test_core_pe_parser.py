from __future__ import annotations

import random
import struct
from dataclasses import replace

import pytest

from _pe_factory import SCN_BSS, SCN_CODE, SCN_DATA, SectionSpec, build_pe
from pe_rebuilder.core.constants import DIR_IMPORT, PE32_MAGIC, PE32_PLUS_MAGIC
from pe_rebuilder.core.errors import ParseError
from pe_rebuilder.core.pe_parser import (
    DataDirectory,
    PEHeader,
    Section,
    effective_raw_offset,
    parse_pe_header,
    rva_to_offset,
    standard_optional_header_size,
)


def _sample(**kwargs):
    sections = [
        SectionSpec(".text", b"\x90" * 0x123, 0, SCN_CODE),
        SectionSpec(".data", b"D" * 0x10, 0x800, SCN_DATA),
        SectionSpec(".bss", b"", 0x400, SCN_BSS),
    ]
    return build_pe(sections=sections, imports={"KERNEL32.dll": ["Sleep"]}, **kwargs)


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_known_fields(pe32_plus):
    built = _sample(pe32_plus=pe32_plus)
    header = parse_pe_header(built.data)
    assert header.magic == (PE32_PLUS_MAGIC if pe32_plus else PE32_MAGIC)
    assert header.is_pe32_plus is pe32_plus
    assert header.pointer_size == (8 if pe32_plus else 4)
    assert header.machine == (0x8664 if pe32_plus else 0x14C)
    assert header.machine_name == ("x86-64" if pe32_plus else "x86")
    assert header.image_base == built.image_base
    assert header.entry_point == built.entry_rva == built.section_rvas[".text"]
    assert header.file_alignment == 0x200
    assert header.section_alignment == 0x1000
    assert header.size_of_image == built.size_of_image
    assert header.size_of_headers == built.header_size
    assert header.e_lfanew == 0x80
    assert header.size_of_optional_header == standard_optional_header_size(header.magic)
    assert header.number_of_rva_and_sizes == 16
    assert len(header.data_directories) == 16
    assert header.directory(DIR_IMPORT) == DataDirectory(*built.import_directory)
    assert header.directory(99) == DataDirectory()
    assert header.subsystem == 3
    assert header.timestamp == 0x5F000000
    assert header.checksum_offset == built.checksum_offset
    assert not header.is_dll
    assert header.raw_headers == built.data[: built.header_size]
    assert [
        (s.name, s.vaddr, s.vsize, s.raw_offset, s.raw_size, s.characteristics) for s in header.sections
    ] == built.sections
    assert header.section_table_end == header.section_table_offset + 40 * len(header.sections)


def test_section_helpers():
    built = _sample()
    header = parse_pe_header(built.data)
    bss = next(section for section in header.sections if section.name == ".bss")
    assert bss.raw_size == 0 and bss.virtual_extent == 0x400
    assert header.section_for_rva(bss.vaddr + 0x3FF) == bss
    assert header.section_for_rva(bss.vaddr + 0x400) is None
    text = header.sections[0]
    assert text.contains_rva(text.vaddr) and not text.contains_rva(text.vaddr - 1)
    assert text.name_bytes == b".text"
    assert Section("x", 0, 0, 0, 0x200, 0).virtual_extent == 0x200


def test_rva_to_offset():
    built = _sample()
    header = parse_pe_header(built.data)
    text = header.sections[0]
    assert rva_to_offset(header, text.vaddr + 5) == text.raw_offset + 5
    assert rva_to_offset(header, 0x10) == 0x10  # headers
    data = header.sections[1]
    assert rva_to_offset(header, data.vaddr + 0x300) is None  # zero-filled tail
    assert rva_to_offset(header, 0x7FFFFFFF) is None
    assert rva_to_offset(header, -1) is None
    assert rva_to_offset(header, "1") is None  # type: ignore[arg-type]


def test_effective_raw_offset_rounds_down_like_the_loader():
    section = Section(".x", 0x1000, 0x10, 0x3FF, 0x200, 0)
    assert effective_raw_offset(section, 0x200) == 0x200
    assert effective_raw_offset(section, 0x1000) == 0x200
    assert effective_raw_offset(section, 0x20) == 0x3FF


def test_header_defaults_and_helpers():
    header = PEHeader(0x8664, [], 0, 0x140000000, 0x200, 0x1000, 0x1000)
    assert header.directory(1) == DataDirectory()
    assert not DataDirectory(0x1000, 0).is_present and DataDirectory(1, 1).is_present
    assert header.machine_name == "x86-64"
    assert PEHeader(0x1234, [], 0, 0, 1, 1, 1).machine_name == "0x1234"


def _patched(data: bytes, offset: int, fmt: str, *values) -> bytes:
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, *values)
    return bytes(out)


def test_malformed_headers_raise_parse_error():
    data = _sample().data
    with pytest.raises(ParseError, match="too few"):
        parse_pe_header(data[:0x3F])
    with pytest.raises(ParseError, match="MZ"):
        parse_pe_header(b"ZM" + data[2:])
    with pytest.raises(ParseError, match="e_lfanew"):
        parse_pe_header(_patched(data, 0x3C, "<I", 0x7FFFFFFF))
    with pytest.raises(ParseError, match="truncated"):
        parse_pe_header(_patched(data, 0x3C, "<I", len(data) - 8))
    with pytest.raises(ParseError, match="PE signature"):
        parse_pe_header(_patched(data, 0x80, "<I", 0))
    with pytest.raises(ParseError, match="sections exceed"):
        parse_pe_header(_patched(data, 0x86, "<H", 0xFFFF))
    with pytest.raises(ParseError, match="magic"):
        parse_pe_header(_patched(data, 0x98, "<H", 0x107))
    with pytest.raises(ParseError, match="SizeOfOptionalHeader"):
        parse_pe_header(_patched(data, 0x94, "<H", 0x20))
    with pytest.raises(ParseError, match="section table"):
        parse_pe_header(data[: 0x98 + 0xF0 + 8])
    with pytest.raises(ParseError, match="optional header is truncated"):
        parse_pe_header(data[: 0x98 + 1])
    with pytest.raises(ParseError, match="optional header is truncated"):
        parse_pe_header(data[: 0x98 + 0x40])
    with pytest.raises(TypeError):
        parse_pe_header("MZ")  # type: ignore[arg-type]


def test_fewer_data_directories():
    built = build_pe(sections=[SectionSpec(".text", b"\xC3", 0, SCN_CODE)], directory_count=2)
    header = parse_pe_header(built.data)
    assert header.number_of_rva_and_sizes == 2
    assert len(header.data_directories) == 2
    assert header.directory(12) == DataDirectory()


def test_number_of_rva_and_sizes_is_clamped():
    data = _sample().data
    opt = 0x98
    patched = _patched(data, opt + 108, "<I", 0xFFFFFFFF)
    header = parse_pe_header(patched)
    assert header.number_of_rva_and_sizes == 0xFFFFFFFF
    assert len(header.data_directories) == 16


def test_section_names_keep_their_bytes():
    built = build_pe(sections=[SectionSpec("A\xe9\x01", b"\xC3", 0, SCN_CODE), SectionSpec("12345678", b"x", 0, SCN_DATA)])
    header = parse_pe_header(built.data)
    assert header.sections[0].name == "A\xe9\x01"
    assert header.sections[0].name_bytes == b"A\xe9\x01"
    assert header.sections[1].name == "12345678"


def test_headers_beyond_the_buffer_are_clipped():
    data = _sample().data
    header = parse_pe_header(data[:0x300])
    assert header.raw_headers == data[:0x300]
    huge = _patched(data, 0x98 + 60, "<I", 0xFFFFFFFF)
    assert parse_pe_header(huge).raw_headers == huge[: len(huge)]


def random_sections(rng, count=None):
    """A random section table: unsorted, overlapping, empty sections, sizes
    from VirtualSize or SizeOfRawData, odd addresses."""
    sections = []
    for index in range(rng.randrange(0, 12) if count is None else count):
        vaddr = rng.choice((0, 0x1000, 0x2000, 0x3000, rng.randrange(0, 0x8000), rng.randrange(0, 0x8000) & ~0xFFF))
        vsize = rng.choice((0, 0, 1, 0x10, 0x800, 0x1000, 0x1800, rng.randrange(0, 0x6000)))
        raw_size = rng.choice((0, 0x200, rng.randrange(0, 0x3000)))
        sections.append(Section(f"s{index}", vaddr, vsize, 0x400, raw_size, 0))
    return sections


def probe_rvas(rng, sections):
    """RVAs at and next to every section start and end, and random ones."""
    rvas = {-1, 0, 1, 0xFFFFFFFF, 1 << 40}
    for section in sections:
        for edge in (section.vaddr, section.vaddr + section.virtual_extent, section.vaddr + section.vsize):
            rvas.update((edge - 1, edge, edge + 1))
    rvas.update(rng.randrange(0, 0x10000) for _ in range(20))
    return sorted(rvas)


def test_section_lookup_equals_the_linear_scan():
    """The binary-search index answers exactly like a walk over the table:
    the first section, in table order, whose virtual extent holds the RVA."""
    rng = random.Random(42)
    sample = parse_pe_header(_sample().data)
    for _ in range(2000):
        header = replace(sample, sections=random_sections(rng))
        for rva in probe_rvas(rng, header.sections):
            expected = next((section for section in header.sections if section.contains_rva(rva)), None)
            assert header.section_for_rva(rva) is expected, (header.sections, rva)


def test_the_section_index_follows_replace():
    header = parse_pe_header(_sample().data)
    first = header.section_for_rva(header.sections[0].vaddr)
    moved = replace(header, sections=[replace(header.sections[0], vaddr=0x9000)] + header.sections[1:])
    assert first is header.sections[0] and moved.section_for_rva(header.sections[0].vaddr) is None
    assert moved.section_for_rva(0x9000) is moved.sections[0] and header.section_for_rva(0x9000) is None
    assert replace(header, sections=[]).section_for_rva(0x1000) is None
