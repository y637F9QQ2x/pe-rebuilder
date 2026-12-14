"""Regression tests for defects found by the 2026-12 audit (core modules)."""

from __future__ import annotations

import json
import struct
from dataclasses import replace

import pytest

from _images import Image, add_delay_import, rip_disp
from _scenario import make_process
from pe_rebuilder.core import report
from pe_rebuilder.core.constants import DIR_BASERELOC
from pe_rebuilder.core.errors import BuildError, Cancelled, LayoutError, ScanError
from pe_rebuilder.core.fixups import analyze_relocations, infer_load_base, relocated_pointers
from pe_rebuilder.core.geometry import next_section_rva
from pe_rebuilder.core.iat_analysis import analyze_iat
from pe_rebuilder.core.layout import map_pe, unmap_sections
from pe_rebuilder.core.models import IATEntry, encode_function_name
from pe_rebuilder.core.module_map import ModuleSpec, dump_module_map, parse_module_map
from pe_rebuilder.core.overrides import dump_import_overrides, parse_import_overrides
from pe_rebuilder.core.pe_parser import Section, parse_pe_header
from pe_rebuilder.core.rebuild import RebuildOptions, rebuild_pe, repair_header

# ------------------------------------------------------------ module maps


def test_a_module_map_of_a_large_process_can_be_saved():
    """Three modules of 60,000 exports each (with hints) are well over 16 MiB of JSON."""
    specs = []
    for module in range(3):
        base = 0x7FF800000000 + module * 0x100000000
        names = {base + 0x1000 + 0x10 * index: f"Qt6Module{module}_ExportedFunctionNumber_{index:08d}_xxxxxxxxxx"
                 for index in range(60000)}
        hints = {name: index % 0xFFFF for index, name in enumerate(names.values())}
        specs.append(ModuleSpec(name=f"Qt6M{module}.dll", base=base, exports=names, size=0x1000000, hints=hints))
    text = dump_module_map(specs)
    assert len(text) > 16 * 1024 * 1024
    parsed = parse_module_map(text)
    assert [len(spec.exports) for spec in parsed] == [60000, 60000, 60000]


def test_names_with_non_utf8_bytes_survive_the_saved_files():
    name = b"Func\xe9".decode("utf-8", errors="surrogateescape")
    text = dump_module_map([ModuleSpec("x.dll", 0x10000000, exports={0x10001000: name})])
    assert text.encode("utf-8").isascii()  # the plugin writes text.encode("utf-8")
    (spec,) = parse_module_map(text.encode("utf-8"))
    assert encode_function_name(spec.exports[0x10001000]) == b"Func\xe9"
    module = b"caf\xe9.dll".decode("utf-8", errors="surrogateescape")
    overrides = dump_import_overrides([IATEntry(0x2000, module, name)])
    parsed = parse_import_overrides(overrides.encode("utf-8"))
    assert parsed.imports[0x2000] == (module, name)
    assert json.loads(overrides)["slots"]["0x2000"] == f"{module}!{name}"


@pytest.mark.parametrize(
    "spec, problem",
    [
        (ModuleSpec("readme.txt:payload.dll", 0x10000, path="C:\\readme.txt:payload.dll"), "without a path"),
        (ModuleSpec("a" * 300 + ".dll", 0x10000, path="C:\\x.dll"), "longer than"),
        (ModuleSpec("x.dll", 0x10000, path="C:\\" + "p" * 5000), "longer than"),
        (ModuleSpec("x.dll", 0x10000, path="C:\\x.dll", size=0x40000000), "exceeds"),
    ],
)
def test_module_spec_problem(spec, problem):
    from pe_rebuilder.core.module_map import module_spec_problem

    assert problem in module_spec_problem(spec)
    assert module_spec_problem(ModuleSpec("x.dll", 0x10000, path="C:\\x.dll", size=0x1000)) is None


# ------------------------------------------------------------- geometry


def test_a_damaged_size_of_headers_does_not_move_the_import_section():
    image = Image()
    header = parse_pe_header(image.bytes())
    expected = next_section_rva(header)
    for damaged in (0x30000000, 0x1000000):
        assert next_section_rva(replace(header, size_of_headers=damaged)) == expected
    assert next_section_rva(replace(header, size_of_headers=0x3000), []) == 0x3000


# ---------------------------------------------------- dump mode delay-load


def _bound_delay_image():
    image = Image()
    rdata, data, text = image.rva[".rdata"], image.rva[".data"], image.rva[".text"]
    slots = add_delay_import(
        image, descriptor=rdata, dll="WINHTTP.dll", functions=["WinHttpOpen", "WinHttpClose"], iat=data,
        names_table=rdata + 0x100, strings=rdata + 0x200, module_handle=data + 0x80,
    )
    thunks = []
    for index, slot in enumerate(slots):
        position = text + 0x40 + 12 * index
        thunks.append(position)
        image.write(position, b"\x48\x8D\x05" + rip_disp(position + 7, slot) + b"\xE9" + bytes(4))
        image.pointer(slot, 0x7FFA_5000_1000 + 0x10 * index)  # bound by the delay-load helper
    image.pointer(data + 0x80, 0x7FFA_5000_0000)  # the module handle the helper stored
    return image, slots, thunks


def test_dump_mode_resets_bound_delay_load_slots():
    image, slots, thunks = _bound_delay_image()
    result = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    mapped = map_pe(result.data)
    for slot, thunk in zip(slots, thunks):
        assert struct.unpack_from("<Q", mapped, slot)[0] == image.base + thunk
    assert struct.unpack_from("<Q", mapped, image.rva[".data"] + 0x80)[0] == 0
    assert any("delay-load IAT slot(s)" in note for note in result.warnings)


def test_dump_mode_reports_delay_load_slots_it_cannot_reset():
    image, slots, thunks = _bound_delay_image()
    for thunk in thunks:
        image.write(thunk, b"\xCC" * 12)  # no thunk refers to the slots
    result = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    assert any("delay-load IAT of WINHTTP.dll still holds 2" in note for note in result.warnings)


# ------------------------------------------------------- base inference


def _relocated(values):
    image = Image(rdata=0x1000, data=max(0x400, 8 * len(values)))
    data, rdata = image.rva[".data"], image.rva[".rdata"]
    entries = b""
    for index, value in enumerate(values):
        image.pointer(data + 8 * index, value)
        entries += struct.pack("<H", (10 << 12) | ((8 * index) & 0xFFF))
    blocks = b""
    for page in range(0, len(entries), 0x400):  # 512 entries (one page of pointers) per block
        chunk = entries[page : page + 0x400]
        blocks += struct.pack("<II", data + (page // 0x400) * 0x1000, 8 + len(chunk)) + chunk
    image.write(rdata, blocks)
    image.directory(DIR_BASERELOC, rdata, len(blocks))
    return image


def test_load_base_inference_polls_cancellation_before_giving_up():
    # Pointers an image size apart: no base fits a quorum, so the old code
    # returned None without polling while it built a list of every window.
    image = _relocated([0x10000000 * (index + 1) for index in range(16)])
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header) is None
    with pytest.raises(Cancelled):
        infer_load_base(image.bytes(), header, is_cancelled=lambda: True)


def test_relocated_pointers_polls_cancellation():
    image = _relocated([0x140001000] * 0x10400)
    header = parse_pe_header(image.bytes())
    assert len(relocated_pointers(image.bytes(), header)) == 0x10400
    with pytest.raises(Cancelled):
        relocated_pointers(image.bytes(), header, is_cancelled=lambda: True)


def test_code_section_check_polls_cancellation():
    image = _relocated([0x140001000] * 8)
    header = parse_pe_header(image.bytes())
    assert analyze_relocations(image.bytes(), header, image.base).present
    with pytest.raises(Cancelled):
        analyze_relocations(image.bytes(), header, image.base, is_cancelled=lambda: True)


# ---------------------------------------------------------------- layout


def test_overlapping_sections_are_rejected_before_they_are_copied():
    image = Image()
    header = parse_pe_header(image.bytes())
    big = Section(".big", 0x1000, 0x100000, 0, 0x100000, header.sections[0].characteristics)
    damaged = replace(header, sections=[big] * 64)
    with pytest.raises(LayoutError, match="overlaps"):
        unmap_sections(image.bytes(), damaged)


# --------------------------------------------------- NumberOfRvaAndSizes


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_directories_hidden_by_number_of_rva_and_sizes_are_recovered(pe32_plus):
    image = Image(pe32_plus=pe32_plus)
    rdata = image.rva[".rdata"]
    image.directory(3, rdata, 0x18)  # Exception
    image.directory(9, rdata + 0x40, 0x28)  # TLS
    image.directory(4, 0x100000, 0x200)  # Security: a file offset, never recovered
    struct.pack_into("<I", image.data, image.optional + (108 if pe32_plus else 92), 2)
    header = parse_pe_header(image.bytes())
    assert len(header.data_directories) == 2
    repaired, notes = repair_header(header, len(image.data))
    assert (repaired.directory(3).rva, repaired.directory(3).size) == (rdata, 0x18)
    assert (repaired.directory(9).rva, repaired.directory(9).size) == (rdata + 0x40, 0x28)
    assert not repaired.directory(4).is_present
    assert any("NumberOfRvaAndSizes was 2" in note and "Exception, TLS" in note for note in notes)
    result = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    assert parse_pe_header(result.data).directory(3).rva == rdata


# --------------------------------------------------------- image base range


def test_a_load_base_that_does_not_fit_is_a_build_error():
    image, _slots, _thunks = _bound_delay_image()
    base = (1 << 64) - 0x1000
    header = parse_pe_header(image.bytes())
    with pytest.raises(ScanError, match="does not fit"):
        analyze_iat(image.bytes(), header, {"WINHTTP.dll": {0x7FFA_5000_1000: "WinHttpOpen"}}, base)
    with pytest.raises(BuildError, match="does not fit"):
        rebuild_pe(image.bytes(), {"WINHTTP.dll": {0x7FFA_5000_1000: "WinHttpOpen"}}, base)
    with pytest.raises(BuildError, match="does not fit"):
        rebuild_pe(image.bytes(), None, -1)


# ---------------------------------------------------------------- reports


def test_report_rows_cut_long_names():
    process = make_process()
    data = bytes(process.image)
    analysis = analyze_iat(data, parse_pe_header(data), process.module_exports(), process.main_base)
    long_name = "N" * 4000
    entries = tuple(replace(entry, name=long_name, module="M" * 1000 + ".dll") for entry in analysis.entries)
    long = replace(analysis, entries=entries)
    markdown = report.render_scan_markdown(long)
    text = report.render_scan_text(long)
    for rendered in (markdown, text):
        assert "N" * (report.MAX_NAME_SHOWN + 1) not in rendered
        assert "M" * (report.MAX_NAME_SHOWN + 1) not in rendered
        assert f"... ({4000 - report.MAX_NAME_SHOWN} more characters)" in rendered
    short = report.render_scan_text(analysis)
    assert all(entry.name in short for entry in analysis.entries)  # ordinary names are shown in full
