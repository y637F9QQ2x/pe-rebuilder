from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from _pe_factory import SCN_BSS, SCN_CODE, SCN_DATA, SectionSpec, build_pe, load_like_windows
from pe_rebuilder.core.constants import MAX_IMAGE_SIZE
from pe_rebuilder.core.errors import LayoutError
from pe_rebuilder.core.layout import image_size, map_pe, unmap_pe, unmap_sections
from pe_rebuilder.core.pe_parser import Section, parse_pe_header
from pe_rebuilder.core.util import align_up


def _sample(pe32_plus: bool = True, **kwargs):
    sections = [
        SectionSpec(".text", bytes(range(256)) * 3, 0, SCN_CODE),
        SectionSpec(".rdata", b"R" * 0x10 + bytes(0x300), 0, 0x40000040),
        SectionSpec(".data", b"D" * 0x20, 0x1800, SCN_DATA),
        SectionSpec(".bss", b"", 0x3000, SCN_BSS),
    ]
    return build_pe(pe32_plus=pe32_plus, sections=sections, imports={"KERNEL32.dll": ["Sleep", "#5"]}, **kwargs)


def _section_memory(image: bytes, header) -> dict[str, bytes]:
    return {
        section.name: image[section.vaddr : section.vaddr + align_up(section.virtual_extent, header.section_alignment)]
        for section in header.sections
    }


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_map_matches_an_independent_loader_model(pe32_plus):
    built = _sample(pe32_plus)
    assert map_pe(built.data) == load_like_windows(built)


def test_image_size():
    built = _sample()
    header = parse_pe_header(built.data)
    assert image_size(header) == built.size_of_image
    bigger = replace(header, size_of_image=0x10)
    assert image_size(bigger) == built.size_of_image
    with pytest.raises(LayoutError):
        image_size(replace(header, section_alignment=0))


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_unmap_sections_cut_the_virtual_extent(pe32_plus):
    built = _sample(pe32_plus)
    mapped = load_like_windows(built)
    header = parse_pe_header(mapped)
    pieces = unmap_sections(mapped, header)
    assert [section.name for _, section in pieces] == [section.name for section in header.sections]
    for (content, section), original in zip(pieces, header.sections):
        assert section.vaddr == original.vaddr
        assert section.vsize == original.virtual_extent == len(content)
        assert section.raw_offset == 0 and section.raw_size == len(content)
        assert content == mapped[original.vaddr : original.vaddr + original.virtual_extent]


@pytest.mark.parametrize("pe32_plus", [True, False])
@pytest.mark.parametrize("trim", [False, True])
def test_map_unmap_reparse_round_trip(pe32_plus, trim):
    built = _sample(pe32_plus)
    mapped = map_pe(built.data)
    rebuilt = unmap_pe(mapped, trim_trailing_zeros=trim)
    header = parse_pe_header(rebuilt)
    original = parse_pe_header(built.data)
    assert [(s.name, s.vaddr, s.virtual_extent, s.characteristics) for s in header.sections] == [
        (s.name, s.vaddr, s.virtual_extent, s.characteristics) for s in original.sections
    ]
    assert header.size_of_image == original.size_of_image
    assert header.entry_point == original.entry_point
    assert header.image_base == original.image_base
    assert header.size_of_headers == original.size_of_headers
    # File layout: aligned, sequential, after the headers.
    position = header.size_of_headers
    for section in header.sections:
        assert section.raw_size % header.file_alignment == 0
        if section.raw_size:
            assert section.raw_offset == position
            position += section.raw_size
        else:
            assert section.raw_offset == 0
    assert len(rebuilt) == position
    # Same memory image, section by section.
    assert _section_memory(map_pe(rebuilt), header) == _section_memory(mapped, original)
    if trim:
        bss = next(section for section in header.sections if section.name == ".bss")
        assert bss.raw_size == 0
        data = next(section for section in header.sections if section.name == ".data")
        assert data.raw_size == 0x200


def test_unmap_keeps_header_bytes_and_rich_data():
    built = _sample()
    mapped = bytearray(map_pe(built.data))
    mapped[0x40:0x48] = b"RICHDATA"  # stub area
    mapped[0x2F0:0x2F8] = b"TRAILING"  # after the section table, inside SizeOfHeaders
    rebuilt = unmap_pe(bytes(mapped))
    assert rebuilt[0x40:0x48] == b"RICHDATA"
    assert rebuilt[0x2F0:0x2F8] == b"TRAILING"


def test_truncated_image_is_zero_filled():
    built = _sample()
    mapped = map_pe(built.data)
    header = parse_pe_header(mapped)
    data_section = next(section for section in header.sections if section.name == ".data")
    short = mapped[: data_section.vaddr + 0x10]
    pieces = dict((section.name, content) for content, section in unmap_sections(short, header))
    assert pieces[".data"] == mapped[data_section.vaddr : data_section.vaddr + 0x10] + bytes(0x1800 - 0x10)
    assert pieces[".bss"] == bytes(0x3000)


def test_zero_virtual_size_uses_raw_size():
    built = build_pe(sections=[SectionSpec(".text", b"\xC3" * 0x10, 0, SCN_CODE)])
    data = bytearray(built.data)
    table = 0x80 + 24 + 0xF0
    struct.pack_into("<I", data, table + 8, 0)  # VirtualSize of .text
    header = parse_pe_header(bytes(data))
    content, section = unmap_sections(map_pe(bytes(data)), header)[0]
    assert section.vsize == 0x200 and len(content) == 0x200


def test_low_alignment_image_keeps_file_equal_to_memory():
    built = build_pe(
        sections=[SectionSpec(".text", b"\xC3" * 0x30, 0x200, SCN_CODE), SectionSpec(".data", b"D" * 0x10, 0x200, SCN_DATA)],
        file_alignment=0x200,
        section_alignment=0x200,
        with_reloc=False,
    )
    mapped = map_pe(built.data)
    rebuilt = unmap_pe(mapped, trim_trailing_zeros=True)  # trimming is ignored here
    header = parse_pe_header(rebuilt)
    for section in header.sections:
        assert section.raw_offset == section.vaddr
        assert section.raw_size == align_up(section.vsize, 0x200)
    assert map_pe(rebuilt)[0x200:] == mapped[0x200:]


@pytest.mark.parametrize(
    "change",
    [
        {"file_alignment": 0},
        {"file_alignment": 0x300},
        {"file_alignment": 0x100},
        {"file_alignment": 0x2000},
        {"section_alignment": 0x1001},
        {"section_alignment": 0x200, "file_alignment": 0x400},
        {"section_alignment": 0x20000000},
    ],
)
def test_invalid_alignments(change):
    built = _sample()
    header = replace(parse_pe_header(built.data), **change)
    with pytest.raises(LayoutError):
        unmap_sections(map_pe(built.data), header)
    with pytest.raises(LayoutError):
        map_pe(built.data, header)


def test_oversized_sections_are_rejected():
    built = _sample()
    header = parse_pe_header(built.data)
    huge = replace(header, sections=[Section(".big", 0x1000, MAX_IMAGE_SIZE, 0, 0, 0)])
    with pytest.raises(LayoutError):
        unmap_sections(b"", huge)
    with pytest.raises(LayoutError):
        map_pe(built.data, replace(header, size_of_image=MAX_IMAGE_SIZE + 0x1000))


def test_unmap_pe_entry_point_override_and_warnings():
    built = _sample()
    mapped = map_pe(built.data)
    notes: list[str] = []
    text_rva = built.section_rvas[".text"]
    rebuilt = unmap_pe(mapped, entry_point=text_rva + 0x10, warnings=notes)
    assert parse_pe_header(rebuilt).entry_point == text_rva + 0x10
    assert notes == []
    assert unmap_pe(mapped, parse_pe_header(built.data)) == unmap_pe(mapped)


def test_data_after_virtual_size_is_kept_on_request():
    built = build_pe(
        sections=[SectionSpec(".text", b"\xC3" * 0x10, 0, SCN_CODE), SectionSpec(".data", b"D" * 0x20, 0x20, SCN_DATA)],
        with_reloc=False,
    )
    mapped = bytearray(map_pe(built.data))
    header = parse_pe_header(bytes(mapped))
    data = header.sections[1]
    mapped[data.vaddr + 0x100 : data.vaddr + 0x104] = b"LATE"  # a packer wrote past VirtualSize
    text = header.sections[0]
    mapped[text.vaddr + 0x10 : text.vaddr + 0x12] = b"\x00\x00"
    plain = dict((section.name, (content, section)) for content, section in unmap_sections(bytes(mapped), header))
    assert plain[".data"][1].vsize == 0x20 and b"LATE" not in plain[".data"][0]
    notes: list[str] = []
    pieces = unmap_sections(bytes(mapped), header, extend_virtual_size=True, warnings=notes)
    extended = dict((section.name, (content, section)) for content, section in pieces)
    assert extended[".data"][1].vsize == 0x104 and extended[".data"][0].endswith(b"LATE")
    assert extended[".text"][1].vsize == text.vsize  # nothing after .text's VirtualSize
    assert notes == ["section '.data': 0xe4 non-zero bytes follow its VirtualSize in memory; VirtualSize extended from 0x20 to 0x104"]
    # The tail never runs into the next section or past the image.
    mapped[text.vaddr + 0xFFF] = 0x41
    longer = dict((section.name, section) for _, section in unmap_sections(bytes(mapped), header, extend_virtual_size=True))
    assert longer[".text"].vsize == 0x1000
    assert unmap_sections(bytes(mapped), header, extend_virtual_size=True)[1][1].vsize == 0x104
    unmap_sections(bytes(mapped), header, extend_virtual_size=True, warnings=None)  # notes are optional
