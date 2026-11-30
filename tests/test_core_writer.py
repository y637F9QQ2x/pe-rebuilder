from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from _pe_factory import SCN_CODE, SCN_DATA, SCN_RDATA, SectionSpec, build_pe
from pe_rebuilder.core import writer
from pe_rebuilder.core.checksum import pe_checksum
from pe_rebuilder.core.constants import (
    DIR_BOUND_IMPORT,
    DIR_DEBUG,
    DIR_IAT,
    DIR_IMPORT,
    DIR_SECURITY,
    DLLCHAR_DYNAMIC_BASE,
    DLLCHAR_FORCE_INTEGRITY,
    SCN_MEM_WRITE,
)
from pe_rebuilder.core.errors import BuildError, LayoutError
from pe_rebuilder.core.import_builder import build_import_directory, build_import_table, parse_imports
from pe_rebuilder.core.layout import map_pe, unmap_sections
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.pe_parser import DataDirectory, PEHeader, Section, parse_pe_header
from pe_rebuilder.core.space import RegionSpace
from pe_rebuilder.core.writer import IMPORT_SECTION_CHARACTERISTICS, next_section_rva, write_pe


def _sample(**kwargs):
    sections = kwargs.pop(
        "sections",
        [
            SectionSpec(".text", b"\x90" * 0x40 + b"\xC3", 0, SCN_CODE),
            SectionSpec(".rdata", bytes(0x80), 0, SCN_RDATA),
            SectionSpec(".data", b"D" * 0x10, 0x1000, SCN_DATA),
        ],
    )
    return build_pe(sections=sections, **kwargs)


def _pieces(built):
    mapped = map_pe(built.data)
    header = parse_pe_header(mapped)
    return header, unmap_sections(mapped, header)


def _iat_entries(built, section=".rdata", pointer_size=8):
    base = built.section_rvas[section]
    return [
        IATEntry(base + 0 * pointer_size, "KERNEL32.dll", "CreateFileW"),
        IATEntry(base + 1 * pointer_size, "KERNEL32.dll", "#3"),
        IATEntry(base + 3 * pointer_size, "USER32.dll", "MessageBoxW"),
    ]


def test_write_with_an_import_table():
    built = _sample()
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    assert rva == 0x5000
    table = build_import_table(_iat_entries(built), rva)
    notes: list[str] = []
    data = write_pe(header, pieces, table, built.entry_rva, warnings=notes)
    out = parse_pe_header(data)
    assert [section.name for section in out.sections] == [".text", ".rdata", ".data", ".reloc", ".imports"]
    imports = out.sections[-1]
    assert (imports.vaddr, imports.vsize, imports.characteristics) == (rva, len(table.data), IMPORT_SECTION_CHARACTERISTICS)
    assert out.directory(DIR_IMPORT) == DataDirectory(rva, table.directory_size)
    assert out.directory(DIR_IAT) == DataDirectory(table.iat_rva, table.iat_size)
    assert out.size_of_image == rva + 0x1000
    assert out.checksum == pe_checksum(data) != 0
    assert sorted(parse_imports(data, out)) == sorted(table.entries)
    space = RegionSpace.for_file(data, out)
    for slot, value in table.thunks:
        assert space.u64(slot) == value  # the IAT holds the lookup values, as a linker writes it
    assert notes == []
    assert write_pe(header, pieces, table.data, built.entry_rva) == data  # bytes input, same file
    assert write_pe(header, pieces, table, built.entry_rva) == data  # deterministic


def test_raw_layout_and_sizes():
    built = _sample()
    header, pieces = _pieces(built)
    data = write_pe(header, pieces, None, built.entry_rva)
    out = parse_pe_header(data)
    position = out.size_of_headers
    for section in out.sections:
        assert section.raw_offset == position and section.raw_size % 0x200 == 0
        position += section.raw_size
    assert len(data) == position
    optional = out.optional_header_offset
    code, initialized, uninitialized = struct.unpack_from("<III", data, optional + 4)
    assert code == 0x200 and uninitialized == 0
    assert initialized == sum(s.raw_size for s in out.sections if s.characteristics & 0x40)
    coff = out.e_lfanew + 4
    assert struct.unpack_from("<II", data, coff + 8) == (0, 0)  # COFF symbol table cleared


def test_import_section_validation():
    built = _sample()
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    wrong_rva = build_import_table(_iat_entries(built), rva + 0x1000)
    with pytest.raises(BuildError, match="was built for RVA"):
        write_pe(header, pieces, wrong_rva, built.entry_rva)
    with pytest.raises(BuildError, match="not an import directory"):
        write_pe(header, pieces, wrong_rva.data, built.entry_rva)
    small = build_import_table(_iat_entries(built, pointer_size=4), rva, pointer_size=4)
    with pytest.raises(BuildError, match="thunks"):
        write_pe(header, pieces, small, built.entry_rva)
    with pytest.raises(BuildError, match="empty"):
        write_pe(header, pieces, b"", built.entry_rva)
    with pytest.raises(BuildError, match="must be bytes or ImportTable"):
        write_pe(header, pieces, 42, built.entry_rva)  # type: ignore[arg-type]
    with pytest.raises(BuildError, match="empty"):
        write_pe(header, pieces, replace(build_import_table(_iat_entries(built), rva), data=b""), built.entry_rva)
    outside = build_import_table([IATEntry(0x9000, "k.dll", "f")], rva)
    with pytest.raises(BuildError, match="does not lie inside a section"):
        write_pe(header, pieces, outside, built.entry_rva)


def test_self_contained_iat_is_rejected():
    built = _sample()
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    data = bytearray(0x200)
    struct.pack_into("<IIIII", data, 0, rva + 0x40, 0, 0, rva + 0x80, rva + 0x60)
    struct.pack_into("<Q", data, 0x40, rva + 0x100)
    struct.pack_into("<Q", data, 0x60, rva + 0x100)
    data[0x80:0x86] = b"k.dll\x00"
    data[0x102:0x104] = b"f\x00"
    with pytest.raises(BuildError, match="inside the import section"):
        write_pe(header, pieces, bytes(data), built.entry_rva)


def test_iat_spanning_sections_makes_the_other_data_sections_writable():
    built = _sample()
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    rdata = built.section_rvas[".rdata"]
    entries = _iat_entries(built, section=".data") + [IATEntry(rdata + 0x48, "k.dll", "Late")]
    table = build_import_table(entries, rva)
    notes: list[str] = []
    out = parse_pe_header(write_pe(header, pieces, table, built.entry_rva, warnings=notes))
    data = built.section_rvas[".data"]
    assert out.directory(DIR_IAT) == DataDirectory(data, 4 * 8)
    assert out.sections[1].characteristics & SCN_MEM_WRITE  # .rdata
    assert not out.sections[0].characteristics & SCN_MEM_WRITE  # .text stays read-only
    assert any("made writable" in note for note in notes)


def test_a_code_section_is_never_made_writable():
    built = _sample()
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    text = built.section_rvas[".text"]
    table = build_import_table(_iat_entries(built) + [IATEntry(text + 0x48, "k.dll", "Late")], rva)
    with pytest.raises(BuildError, match="code section '.text'"):
        write_pe(header, pieces, table, built.entry_rva)
    # The section holding most slots is covered by the IAT directory instead,
    # which the loader makes writable while it binds: that is allowed for code.
    code_iat = build_import_table(_iat_entries(built, section=".text"), rva)
    out = parse_pe_header(write_pe(header, pieces, code_iat, built.entry_rva))
    assert out.directory(DIR_IAT).rva == text and not out.sections[0].characteristics & SCN_MEM_WRITE


def test_slots_in_trimmed_tails_are_restored():
    built = _sample()
    header, pieces = _pieces(built)
    pieces = [(content.rstrip(b"\x00") if section.name == ".rdata" else content, section) for content, section in pieces]
    assert len(pieces[1][0]) == 0
    rva = next_section_rva(header, [section for _, section in pieces])
    table = build_import_table(_iat_entries(built), rva)
    data = write_pe(header, pieces, table, built.entry_rva)
    out = parse_pe_header(data)
    space = RegionSpace.for_file(data, out)
    for slot, value in table.thunks:
        assert space.u64(slot) == value


def test_header_growth_and_preserved_trailing_bytes():
    built = _sample()
    header, pieces = _pieces(built)
    raw = bytearray(header.raw_headers)
    table_end = header.section_table_end
    raw[table_end + 0x40 : table_end + 0x48] = b"KEEPTHIS"
    bound = DataDirectory(table_end + 0x40, 8)
    directories = list(header.data_directories)
    directories[DIR_BOUND_IMPORT] = bound
    header = replace(header, raw_headers=bytes(raw), data_directories=directories)
    plain = write_pe(header, pieces, None, built.entry_rva)
    assert plain[table_end + 0x40 : table_end + 0x48] == b"KEEPTHIS"
    assert parse_pe_header(plain).directory(DIR_BOUND_IMPORT) == bound
    # Adding the import section rewrites the bound imports away.
    rva = next_section_rva(header, [section for _, section in pieces])
    notes: list[str] = []
    rebuilt = write_pe(header, pieces, build_import_table(_iat_entries(built), rva), built.entry_rva, warnings=notes)
    assert parse_pe_header(rebuilt).directory(DIR_BOUND_IMPORT) == DataDirectory()
    assert "the Bound Import directory was cleared" in notes


def test_clobbered_header_data_is_dropped():
    built = _sample()
    header, pieces = _pieces(built)
    raw = bytearray(header.raw_headers)
    table_end = header.section_table_end
    raw[table_end : table_end + 8] = b"CLOBBER!"
    directories = list(header.data_directories)
    directories[DIR_DEBUG] = DataDirectory(table_end, 8)
    header = replace(header, raw_headers=bytes(raw), data_directories=directories)
    rva = next_section_rva(header, [section for _, section in pieces])
    notes: list[str] = []
    data = write_pe(header, pieces, build_import_table(_iat_entries(built), rva), built.entry_rva, warnings=notes)
    assert parse_pe_header(data).directory(DIR_DEBUG) == DataDirectory()
    assert any("Debug directory pointed into header bytes" in note for note in notes)


def _tight_header(e_lfanew: int):
    """A low-alignment image whose first section starts right after the headers."""
    built = build_pe(
        sections=[SectionSpec(".text", b"\xC3" * 0x10, 0x200, SCN_CODE), SectionSpec(".data", bytes(0x40), 0x200, SCN_DATA)],
        file_alignment=0x200,
        section_alignment=0x200,
        with_reloc=False,
        e_lfanew=e_lfanew,
    )
    mapped = map_pe(built.data)
    header = parse_pe_header(mapped)
    return built, header, unmap_sections(mapped, header)


def test_headers_are_compacted_when_needed():
    built, header, pieces = _tight_header(0xA0)  # 0xA0 + 0x18 + 0xF0 + 3 * 0x28 > 0x200
    rva = next_section_rva(header, [section for _, section in pieces])
    table = build_import_table([IATEntry(built.section_rvas[".data"] + 8, "k.dll", "f")], rva, alignment=0x200)
    notes: list[str] = []
    data = write_pe(header, pieces, table, built.entry_rva, warnings=notes)
    out = parse_pe_header(data)
    assert out.e_lfanew == 0x40 and len(out.sections) == 3
    assert any("moved to offset 0x40" in note for note in notes)
    assert [entry.name for entry in parse_imports(data, out)] == ["f"]
    for section in out.sections:
        assert section.raw_offset == section.vaddr  # low alignment: file layout == memory layout
    with pytest.raises(BuildError, match="do not fit"):
        write_pe(header, pieces, table, built.entry_rva, compact_headers=False)


def test_no_room_at_all():
    built, header, pieces = _tight_header(0x40)
    many = [
        (bytes(0x10), Section(f".s{index}", 0x200 * (index + 1), 0x200, 0, 0, SCN_DATA)) for index in range(12)
    ]
    with pytest.raises(BuildError, match="do not fit"):
        write_pe(header, many, None, 0x200)


def test_options_and_header_flags():
    built = _sample(dll_characteristics=DLLCHAR_DYNAMIC_BASE | DLLCHAR_FORCE_INTEGRITY | 0x100)
    header, pieces = _pieces(built)
    directories = list(header.data_directories)
    directories[DIR_SECURITY] = DataDirectory(0x5000, 0x100)
    header = replace(header, data_directories=directories)
    notes: list[str] = []
    data = write_pe(header, pieces, None, built.entry_rva, image_base=0x7FF600000000, clear_dynamic_base=True, warnings=notes)
    out = parse_pe_header(data)
    assert out.image_base == 0x7FF600000000
    assert out.dll_characteristics == 0x100
    assert out.directory(DIR_SECURITY) == DataDirectory()
    assert any("FORCE_INTEGRITY" in note for note in notes)
    assert any("certificate" in note for note in notes)
    kept = parse_pe_header(write_pe(header, pieces, None, built.entry_rva))
    assert kept.dll_characteristics == DLLCHAR_DYNAMIC_BASE | 0x100


@pytest.mark.parametrize("base", [0x12345, -0x10000, 1 << 64, "0x10000", True])
def test_invalid_image_base(base):
    built = _sample()
    header, pieces = _pieces(built)
    with pytest.raises(BuildError):
        write_pe(header, pieces, None, built.entry_rva, image_base=base)  # type: ignore[arg-type]


def test_image_base_limits():
    built = _sample(pe32_plus=False)
    header, pieces = _pieces(built)
    with pytest.raises(BuildError, match="does not fit"):
        write_pe(header, pieces, None, built.entry_rva, image_base=0x100000000)
    write_pe(header, pieces, None, built.entry_rva, image_base=0xFFFF0000)  # ends below 4 GiB
    notes: list[str] = []
    write_pe(header, pieces, None, built.entry_rva, image_base=0, warnings=notes)
    assert any("image base is 0" in note for note in notes)


def test_entry_point_checks():
    built = _sample()
    header, pieces = _pieces(built)
    with pytest.raises(BuildError, match="entry point"):
        write_pe(header, pieces, None, 0x100000)
    with pytest.raises(BuildError, match="entry point"):
        write_pe(header, pieces, None, -1)
    notes: list[str] = []
    write_pe(header, pieces, None, 0, warnings=notes)
    assert any("only makes sense for a DLL" in note for note in notes)
    notes.clear()
    write_pe(header, pieces, None, 0x10, warnings=notes)
    assert any("not inside any section" in note for note in notes)
    dll = _sample(dll=True)
    dll_header, dll_pieces = _pieces(dll)
    notes.clear()
    write_pe(dll_header, dll_pieces, None, 0, warnings=notes)
    assert notes == []


def test_section_validation():
    built = _sample()
    header, pieces = _pieces(built)
    swapped = [pieces[1], pieces[0]] + pieces[2:]
    with pytest.raises(LayoutError, match="overlaps or precedes"):
        write_pe(header, swapped, None, built.entry_rva)
    misaligned = [(pieces[0][0], replace(pieces[0][1], vaddr=0x1100))] + pieces[1:]
    with pytest.raises(LayoutError, match="not aligned"):
        write_pe(header, misaligned, None, built.entry_rva)
    for bad, message in [
        ([(b"x", replace(pieces[0][1], name="toolongname"))], "longer than 8"),
        ([(b"x", replace(pieces[0][1], name="Ā"))], "Latin-1"),
        ([(b"x", replace(pieces[0][1], name=5))], "must be a str"),
        ([(bytes(0x2000), replace(pieces[0][1], vsize=0x10))], "virtual size"),
        ([(b"x", replace(pieces[0][1], vsize=-1))], "vsize"),
        ([("text", pieces[0][1])], "contents must be bytes"),
        ([(b"x", "not a section")], "expected Section"),
        ([(b"x",)], "pair"),
        ("nope", "sequence"),
    ]:
        with pytest.raises(BuildError, match=message):
            write_pe(header, bad, None, built.entry_rva)  # type: ignore[arg-type]
    with pytest.raises(BuildError, match="section name"):
        write_pe(header, pieces, None, built.entry_rva, import_section_name="much too long")


def test_header_validation():
    built = _sample()
    header, pieces = _pieces(built)
    with pytest.raises(BuildError, match="expected PEHeader"):
        write_pe("header", pieces, None, built.entry_rva)  # type: ignore[arg-type]
    for change, message in [
        ({"magic": 0x107}, "magic"),
        ({"machine": 0x10000}, "machine"),
        ({"timestamp": -1}, "timestamp"),
        ({"raw_headers": "text"}, "raw_headers"),
        ({"data_directories": "x"}, "data_directories"),
        ({"data_directories": [DataDirectory(-1, 0)]}, "data directory 0"),
        ({"data_directories": [(1, 2)]}, "data directory 0"),
    ]:
        with pytest.raises(BuildError, match=message):
            write_pe(replace(header, **change), pieces, None, built.entry_rva)
    with pytest.raises(LayoutError):
        write_pe(replace(header, file_alignment=0x300), pieces, None, built.entry_rva)


def test_limits(monkeypatch):
    built = _sample()
    header, pieces = _pieces(built)
    monkeypatch.setattr(writer, "MAX_SECTIONS", 2)
    with pytest.raises(BuildError, match="sections exceed"):
        write_pe(header, pieces, None, built.entry_rva)
    monkeypatch.setattr(writer, "MAX_SECTIONS", 1024)
    monkeypatch.setattr(writer, "MAX_IMAGE_SIZE", 0x1000)
    with pytest.raises(BuildError, match="the output would be"):
        write_pe(header, pieces, None, built.entry_rva)
    monkeypatch.setattr(writer, "MAX_IMAGE_SIZE", 0x800)
    with pytest.raises(BuildError, match="bytes; the limit is"):
        write_pe(header, pieces, None, built.entry_rva)


def test_unusable_raw_headers_are_replaced():
    built = _sample()
    header, pieces = _pieces(built)
    for raw in (b"junk", header.raw_headers):
        changed = replace(header, raw_headers=raw, e_lfanew=0x40 if raw != b"junk" else header.e_lfanew)
        out = parse_pe_header(write_pe(changed, pieces, None, built.entry_rva))
        assert out.e_lfanew == 0x40  # synthesized: the template no longer matches the header
        assert out.size_of_optional_header == 240


def test_import_tables_given_by_the_caller_are_checked():
    built = _sample()
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    table = build_import_table(_iat_entries(built), rva)
    with pytest.raises(BuildError, match="out-of-range values"):
        write_pe(header, pieces, replace(table, directory_size=-1), built.entry_rva)
    empty = parse_pe_header(write_pe(header, pieces, replace(table, descriptors=()), built.entry_rva))
    assert empty.directory(DIR_IAT) == DataDirectory()
    assert empty.directory(DIR_IMPORT) == DataDirectory(rva, table.directory_size)


def test_slots_in_writable_sections_change_nothing():
    built = _sample()
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    entries = _iat_entries(built) + [IATEntry(built.section_rvas[".data"] + 0x10, "k.dll", "InData")]
    notes: list[str] = []
    out = parse_pe_header(write_pe(header, pieces, build_import_table(entries, rva), built.entry_rva, warnings=notes))
    assert [section.characteristics for section in out.sections[:3]] == [s.characteristics for _, s in pieces[:3]]
    assert notes == []


def test_synthesized_headers_for_a_header_built_in_code():
    for pe32_plus in (True, False):
        header = PEHeader(
            machine=0x8664 if pe32_plus else 0x14C,
            sections=[],
            entry_point=0x1000,
            image_base=0x140000000 if pe32_plus else 0x400000,
            file_alignment=0x200,
            section_alignment=0x1000,
            size_of_image=0,
            magic=0x20B if pe32_plus else 0x10B,
            size_of_optional_header=240 if pe32_plus else 224,
            characteristics=0x22,
            subsystem=3,
        )
        sections = [(b"\xC3", Section(".text", 0x1000, 0x10, 0, 0, SCN_CODE))]
        data = write_pe(header, sections, None, 0x1000)
        out = parse_pe_header(data)
        assert out.e_lfanew == 0x40 and out.subsystem == 3 and out.size_of_image == 0x2000
        assert out.sections[0].name == ".text" and data[out.sections[0].raw_offset] == 0xC3
        optional = out.optional_header_offset
        assert struct.unpack_from("<HH", data, optional + 40) == (6, 0)  # OS version
        assert out.checksum == pe_checksum(data)


def test_short_optional_headers_are_extended():
    built = _sample(directory_count=2)
    header, pieces = _pieces(built)
    assert len(header.data_directories) == 2
    rva = next_section_rva(header, [section for _, section in pieces])
    data = write_pe(header, pieces, build_import_table(_iat_entries(built), rva), built.entry_rva)
    out = parse_pe_header(data)
    assert out.size_of_optional_header == 240 and out.number_of_rva_and_sizes == 16
    assert out.directory(DIR_IAT).is_present
    assert len(parse_imports(data, out)) == 3


def test_debug_directory_pointers_are_updated():
    built = _sample()
    header, pieces = _pieces(built)
    rdata_rva = built.section_rvas[".rdata"]
    content, section = pieces[1]
    content = bytearray(content)
    # Entry 1: CodeView data inside .rdata; entry 2: data that is not mapped;
    # entry 3: data in the zero-filled part of .data (no file bytes behind it).
    data_rva = built.section_rvas[".data"]
    struct.pack_into("<IIHHIIII", content, 0, 0, 0, 0, 0, 2, 0x10, rdata_rva + 0x60, 0x12345)
    struct.pack_into("<IIHHIIII", content, 28, 0, 0, 0, 0, 2, 0x10, 0, 0x99999)
    struct.pack_into("<IIHHIIII", content, 56, 0, 0, 0, 0, 2, 0x10, data_rva + 0x800, 0x77777)
    content[0x60:0x64] = b"RSDS"
    pieces[1] = (bytes(content), section)
    pieces[2] = (pieces[2][0][:0x10], pieces[2][1])
    directories = list(header.data_directories)
    directories[DIR_DEBUG] = DataDirectory(rdata_rva, 84)
    header = replace(header, data_directories=directories)
    data = write_pe(header, pieces, None, built.entry_rva)
    out = parse_pe_header(data)
    rdata = out.sections[1]
    first_pointer = struct.unpack_from("<I", data, rdata.raw_offset + 24)[0]
    assert data[first_pointer : first_pointer + 4] == b"RSDS"
    assert struct.unpack_from("<I", data, rdata.raw_offset + 28 + 24)[0] == 0
    assert struct.unpack_from("<I", data, rdata.raw_offset + 56 + 24)[0] == 0


def test_debug_directory_edge_cases(monkeypatch):
    built = _sample()
    header, pieces = _pieces(built)
    directories = list(header.data_directories)
    directories[DIR_DEBUG] = DataDirectory(0x9000, 28)
    notes: list[str] = []
    write_pe(replace(header, data_directories=directories), pieces, None, built.entry_rva, warnings=notes)
    assert any("not backed by section data" in note for note in notes)
    monkeypatch.setattr(writer, "MAX_DEBUG_ENTRIES", 1)
    directories[DIR_DEBUG] = DataDirectory(built.section_rvas[".rdata"], 84)
    notes.clear()
    write_pe(replace(header, data_directories=directories), pieces, None, built.entry_rva, warnings=notes)
    assert any("only the first 1 of 3" in note for note in notes)


def test_next_section_rva():
    built = _sample()
    header = parse_pe_header(built.data)
    assert next_section_rva(header) == built.size_of_image
    assert next_section_rva(header, []) == 0x1000
    with pytest.raises(LayoutError):
        next_section_rva(replace(header, section_alignment=3))
    assert writer.next_section_rva is next_section_rva


def test_bytes_import_section_equivalent_to_builder_output():
    built = _sample(pe32_plus=False)
    header, pieces = _pieces(built)
    rva = next_section_rva(header, [section for _, section in pieces])
    entries = _iat_entries(built, pointer_size=4)
    first = write_pe(header, pieces, build_import_directory(entries, rva, pointer_size=4), built.entry_rva)
    second = write_pe(header, pieces, build_import_table(entries, rva, pointer_size=4), built.entry_rva)
    assert first == second
    out = parse_pe_header(first)
    assert out.pointer_size == 4
    assert sorted(parse_imports(first, out)) == sorted(entries)
