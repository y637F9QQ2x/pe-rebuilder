from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from _pe_factory import SCN_CODE, SCN_DATA, SectionSpec, build_pe
from _scenario import make_process
from pe_rebuilder.core import rebuild
from pe_rebuilder.core.constants import DIR_IAT, DIR_IMPORT, DLLCHAR_DYNAMIC_BASE, FILE_EXECUTABLE_IMAGE
from pe_rebuilder.core.errors import BuildError, Cancelled, LayoutError, ParseError
from pe_rebuilder.core.import_builder import parse_imports
from pe_rebuilder.core.layout import map_pe
from pe_rebuilder.core.pe_parser import PEHeader, Section, parse_pe_header
from pe_rebuilder.core.rebuild import RebuildOptions, rebuild_pe, repair_header
from pe_rebuilder.core.util import align_up


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_rebuild_of_a_synthetic_process(pe32_plus):
    process = make_process(pe32_plus=pe32_plus)
    result = rebuild_pe(process.image, process.module_exports(), process.main_base)
    header = result.header
    assert result.image_base == header.image_base == process.main_base
    assert result.entry_point == process.main.entry_rva
    assert header.pointer_size == process.pointer_size
    found = {entry.rva: (entry.module, entry.name) for entry in parse_imports(result.data, header)}
    assert found == process.expected
    assert {(entry.rva, entry.module, entry.name) for entry in result.imports} == {
        (rva, module, name) for rva, (module, name) in process.expected.items()
    }
    assert header.directory(DIR_IMPORT).rva == header.sections[-1].vaddr
    assert header.directory(DIR_IAT).is_present
    assert result.warnings == ()
    assert result.scan is not None and len(result.scan.entries) == len(process.expected)
    # The rebuilt file maps back to the dumped image, except for the IAT slots,
    # which now hold lookup values again.
    remapped = map_pe(result.data)
    slots = set(process.expected)
    size = process.pointer_size
    for section in parse_pe_header(process.image).sections:
        span = align_up(section.virtual_extent, 0x1000)
        for offset in range(section.vaddr, section.vaddr + span, size):
            if offset in slots:
                continue
            assert remapped[offset : offset + size] == process.image[offset : offset + size], hex(offset)


def test_rebuilt_file_rebuilds_to_the_same_imports():
    process = make_process()
    first = rebuild_pe(process.image, process.module_exports(), process.main_base)
    image = bytearray(map_pe(first.data))
    for rva, key in process.expected.items():  # what the loader would do
        struct.pack_into("<Q", image, rva, process.addresses[key])
    second = rebuild_pe(bytes(image), process.module_exports(), process.main_base)
    assert second.imports == first.imports
    assert [section.name for section in second.header.sections][-2:] == [".imports", ".imports"]


def test_without_exports_or_matches():
    process = make_process(wipe_imports=False)
    legacy = RebuildOptions(use_import_directory=False)  # the value scan alone
    result = rebuild_pe(process.image, None, process.main_base, options=legacy)
    assert result.import_table is None and result.scan is None
    assert any("no module exports" in note for note in result.warnings)
    assert "no usable import directory" in result.import_problem
    assert result.header.directory(DIR_IMPORT) == parse_pe_header(process.image).directory(DIR_IMPORT)
    nothing = rebuild_pe(process.image, {"x.dll": {0x1234: "Nothing"}}, process.main_base, options=legacy)
    assert nothing.import_table is None and nothing.scan is not None
    assert any("no IAT slots matched" in note for note in nothing.warnings)
    assert nothing.import_problem.startswith("no IAT slots matched")
    skipped = rebuild_pe(process.image, process.module_exports(), process.main_base,
                         options=RebuildOptions(rebuild_imports=False))
    assert skipped.import_table is None and skipped.warnings == ()
    assert skipped.lookup_values_restored == len(process.expected) and skipped.import_problem == ""


def test_the_in_memory_import_directory_is_enough_without_exports():
    process = make_process(wipe_imports=False)
    result = rebuild_pe(process.image, None, process.main_base)
    found = {entry.rva: (entry.module, entry.name) for entry in parse_imports(result.data, result.header)}
    assert found == process.expected
    assert {entry.source for entry in result.imports} == {"directory"}
    assert result.import_problem == "" and result.scan is None
    assert result.analysis is not None and len(result.analysis.directory_used) == 2


def test_unresolved_slots_are_reported():
    process = make_process()
    image = bytearray(process.image)
    first, second = sorted(process.expected)[:2]
    struct.pack_into("<Q", image, second, 0x7FFA0000BEEF)  # a hooked import
    result = rebuild_pe(bytes(image), process.module_exports(), process.main_base)
    assert second not in {entry.rva for entry in result.imports}
    assert any("match no export" in note for note in result.warnings)


def test_headers_from_disk_replace_erased_ones():
    process = make_process()
    image = bytearray(process.image)
    image[: 0x400] = bytes(0x400)  # anti-dump: headers wiped
    with pytest.raises(ParseError):
        rebuild_pe(bytes(image), process.module_exports(), process.main_base)
    disk_header = parse_pe_header(process.main.data)
    result = rebuild_pe(bytes(image), process.module_exports(), process.main_base, header=disk_header)
    found = {entry.rva: (entry.module, entry.name) for entry in parse_imports(result.data, result.header)}
    assert found == process.expected
    assert result.image_base == process.main_base


def test_options():
    process = make_process()
    plain = rebuild_pe(process.image, process.module_exports(), process.main_base)
    options = RebuildOptions(trim_trailing_zeros=True, clear_dynamic_base=True, import_section_name=".newimp")
    result = rebuild_pe(process.image, process.module_exports(), process.main_base, options=options, oep=0x1010)
    assert len(result.data) < len(plain.data)
    assert not result.header.dll_characteristics & DLLCHAR_DYNAMIC_BASE
    assert plain.header.dll_characteristics & DLLCHAR_DYNAMIC_BASE
    assert result.header.sections[-1].name == ".newimp"
    assert result.entry_point == 0x1010
    assert result.imports == plain.imports
    with pytest.raises(BuildError):
        rebuild_pe(process.image, options="fast")  # type: ignore[arg-type]


def test_cancellation_and_limits(monkeypatch):
    process = make_process()
    with pytest.raises(Cancelled):
        rebuild_pe(process.image, process.module_exports(), process.main_base, is_cancelled=lambda: True)
    with pytest.raises(Cancelled):
        rebuild_pe(process.image, None, process.main_base, is_cancelled=lambda: True)
    monkeypatch.setattr(rebuild, "MAX_IMAGE_SIZE", 0x1000)
    with pytest.raises(LayoutError):
        rebuild_pe(process.image, None, process.main_base)


def test_progress_is_forwarded():
    process = make_process()
    seen = []
    rebuild_pe(process.image, process.module_exports(), process.main_base, progress=lambda done, total: seen.append(done))
    assert seen and seen[-1] > 0


def test_self_check_detects_a_wrong_import_directory(monkeypatch):
    process = make_process()
    monkeypatch.setattr(rebuild, "parse_imports", lambda data, header: [])
    with pytest.raises(BuildError, match="self-check"):
        rebuild_pe(process.image, process.module_exports(), process.main_base)


def test_self_check_detects_wrong_iat_values():
    process = make_process()
    result = rebuild_pe(process.image, process.module_exports(), process.main_base)
    table = result.import_table
    broken = replace(
        table,
        descriptors=tuple(replace(d, thunks=tuple(value + 2 for value in d.thunks)) for d in table.descriptors),
    )
    with pytest.raises(BuildError, match="lookup value"):
        rebuild._verify(result.data, result.header, broken)
    rebuild._verify(result.data, result.header, table)
    moved = replace(table, descriptors=tuple(replace(d, first_thunk=0x7FFF0000) for d in table.descriptors))
    with pytest.raises(BuildError, match="outside every section"):
        rebuild._verify(result.data, result.header, moved)


def test_repair_can_be_turned_off():
    process = make_process()
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    struct.pack_into("<I", image, header.optional_header_offset + 36, 0x300)  # FileAlignment
    repaired = rebuild_pe(bytes(image), process.module_exports(), process.main_base)
    assert repaired.header.file_alignment == 0x200 and "FileAlignment" in repaired.warnings[0]
    with pytest.raises(LayoutError):
        rebuild_pe(bytes(image), process.module_exports(), process.main_base,
                   options=RebuildOptions(repair_header=False))


def _header(**changes) -> PEHeader:
    built = build_pe(
        sections=[
            SectionSpec(".text", b"\xC3" * 0x10, 0, SCN_CODE),
            SectionSpec(".data", b"D" * 0x10, 0x2000, SCN_DATA),
        ],
        with_reloc=False,
    )
    return replace(parse_pe_header(built.data), **changes)


def test_repair_header_fixes_common_damage():
    good = _header()
    assert repair_header(good, good.size_of_image) == (good, [])
    text, data = good.sections
    damaged = replace(
        good,
        file_alignment=0,
        section_alignment=12345,
        characteristics=good.characteristics & ~FILE_EXECUTABLE_IMAGE,
        sections=[replace(data, vsize=0x9000), replace(text, vsize=0, raw_size=0)],
    )
    repaired, notes = repair_header(damaged, 0x5000)
    assert repaired.file_alignment == 0x200 and repaired.section_alignment == 0x1000
    assert repaired.characteristics & FILE_EXECUTABLE_IMAGE
    assert [section.name for section in repaired.sections] == [".text", ".data"]
    assert repaired.sections[0].vsize == data.vaddr - text.vaddr  # had no size
    assert repaired.sections[1].vsize == 0x5000 - data.vaddr  # ran past the end of the image
    assert len(notes) == 6


def test_repair_header_low_alignment_and_file_alignment():
    header = _header(section_alignment=0x200, file_alignment=0x1000)
    repaired, notes = repair_header(header, header.size_of_image)
    assert repaired.file_alignment == 0x200 and len(notes) == 1
    consistent = _header(section_alignment=0x200, file_alignment=0x200)
    assert repair_header(consistent, consistent.size_of_image) == (consistent, [])
    header = _header(file_alignment=0x2000)
    repaired, notes = repair_header(header, header.size_of_image)
    assert repaired.file_alignment == 0x200


def test_repair_merges_sections_that_start_at_the_same_address():
    header = _header()
    text, data = header.sections
    same_start = replace(header, sections=[text, replace(data, vaddr=text.vaddr, vsize=0x3000)])
    repaired, notes = repair_header(same_start, header.size_of_image)
    assert len(repaired.sections) == 1
    merged = repaired.sections[0]
    assert merged.name == ".text" and merged.characteristics == text.characteristics | data.characteristics
    assert any("both start at RVA" in note and "merged" in note for note in notes)


def test_repair_drops_section_entries_at_rva_zero():
    header = _header()
    text, data = header.sections
    empty = replace(text, name=".empty", vaddr=0, vsize=0, raw_size=0)
    repaired, notes = repair_header(replace(header, sections=[empty, text, data]), header.size_of_image)
    assert [section.name for section in repaired.sections] == [".text", ".data"]
    assert any("RVA 0" in note and "dropped" in note for note in notes)


def test_repair_leaves_unfixable_layouts_to_the_writer():
    header = _header()
    text, data = header.sections
    misaligned = replace(header, sections=[text, replace(data, vaddr=text.vaddr + 0x10)])
    repaired, _ = repair_header(misaligned, header.size_of_image)
    with pytest.raises(LayoutError):
        rebuild_pe(map_pe(build_pe(sections=[SectionSpec(".text", b"\xC3", 0, SCN_CODE)]).data), header=repaired)


def test_an_iat_slot_in_the_alignment_padding_is_covered_by_the_section():
    """A slot after a section's VirtualSize but inside its aligned extent is
    mapped and filled by the loader; the rebuilt section's VirtualSize grows to
    cover it, so the rebuild (and its self-check) succeeds."""
    import json

    from _images import Image
    from pe_rebuilder.core.overrides import parse_import_overrides

    image = Image(data=0x100)  # .data: VirtualSize 0x100, aligned to 0x1000
    data = image.rva[".data"]
    slot = data + 0x800
    assert image.read_pointer(slot) == 0
    overrides = parse_import_overrides(json.dumps(
        {"format": "pe-rebuilder-import-overrides", "version": 1, "slots": {f"{slot:#x}": "KERNEL32.dll!CreateFileW"}}
    ))
    result = rebuild_pe(image.bytes(), None, image.base, overrides=overrides)
    assert [(entry.rva, entry.module, entry.name) for entry in parse_imports(result.data, result.header)] == [
        (slot, "KERNEL32.dll", "CreateFileW")
    ]
    section = next(section for section in result.header.sections if section.name == ".data")
    assert section.vaddr == data and section.vsize >= 0x800 + 8 and section.vsize <= 0x1000
    assert result.header.section_for_rva(slot) == section
    assert any("VirtualSize of section(s) .data was extended" in note for note in result.warnings)


def test_section_beyond_the_image_is_kept():
    header = _header()
    text, data = header.sections
    far = replace(header, sections=[text, replace(data, vaddr=0x8000)])
    repaired, notes = repair_header(far, 0x4000)
    assert repaired.sections[1].vaddr == 0x8000 and repaired.sections[1].vsize == 0x2000
    assert isinstance(repaired.sections[0], Section)
