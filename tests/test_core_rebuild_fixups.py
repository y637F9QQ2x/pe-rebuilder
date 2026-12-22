"""rebuild_pe: run-time state, relocations, overlays and the dump mode."""

from __future__ import annotations

import os
import struct
import time
from dataclasses import replace

import pytest

from _images import Image, add_delay_import, rip_disp
from _pe_factory import SCN_BSS, SCN_CODE, SectionSpec, align
from _scenario import make_process
from pe_rebuilder.core import rebuild
from pe_rebuilder.core.checksum import pe_checksum
from pe_rebuilder.core.constants import (
    DIR_BASERELOC,
    DIR_BOUND_IMPORT,
    DIR_EXPORT,
    DLLCHAR_DYNAMIC_BASE,
    FILE_RELOCS_STRIPPED,
    MACHINE_ARM64,
)
from pe_rebuilder.core.errors import BuildError, Cancelled
from pe_rebuilder.core.fixups import COOKIE_DEFAULT_64
from pe_rebuilder.core.import_builder import parse_imports
from pe_rebuilder.core.layout import map_pe
from pe_rebuilder.core.pe_parser import DataDirectory, parse_pe_header
from pe_rebuilder.core.report import render_rebuild_markdown, render_rebuild_text
from pe_rebuilder.core.rebuild import (
    RELOCATIONS_KEEP,
    RELOCATIONS_STRIP,
    TLS_CLEAR,
    TLS_CLEAR_OUTSIDE_ENTRY,
    RebuildOptions,
    fill_empty_directories,
    rebuild_pe,
)


def _break_relocations(process):
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    reloc = header.directory(DIR_BASERELOC).rva
    struct.pack_into("<I", image, reloc + 4, 4)  # SizeOfBlock below 8
    return bytes(image)


def test_broken_relocations_are_removed_automatically():
    process = make_process()
    image = _break_relocations(process)
    result = rebuild_pe(image, process.module_exports(), process.main_base)
    header = result.header
    assert result.relocations_stripped and result.relocations.fatal
    assert not header.directory(DIR_BASERELOC).is_present
    assert header.characteristics & FILE_RELOCS_STRIPPED and not header.dll_characteristics & DLLCHAR_DYNAMIC_BASE
    assert any("unusable" in note and "it was removed" in note for note in result.warnings)
    kept = rebuild_pe(image, process.module_exports(), process.main_base, options=RebuildOptions(relocations=RELOCATIONS_KEEP))
    assert not kept.relocations_stripped and kept.header.directory(DIR_BASERELOC).is_present
    assert any("will fail to load" in note for note in kept.warnings)


def test_relocations_can_always_be_removed_and_valid_ones_are_kept():
    process = make_process()
    plain = rebuild_pe(process.image, process.module_exports(), process.main_base)
    assert plain.relocations.present and not plain.relocations_stripped and plain.warnings == ()
    assert plain.header.directory(DIR_BASERELOC).is_present
    stripped = rebuild_pe(process.image, process.module_exports(), process.main_base,
                          options=RebuildOptions(relocations=RELOCATIONS_STRIP))
    assert stripped.relocations_stripped and not stripped.header.directory(DIR_BASERELOC).is_present
    assert any("only loads at its ImageBase" in note for note in stripped.warnings)
    dll = Image(dll=True, with_reloc=True)
    result = rebuild_pe(dll.bytes(), None, dll.base, options=RebuildOptions(relocations=RELOCATIONS_STRIP, rebuild_imports=False))
    assert any("a DLL without relocations" in note for note in result.warnings)


def test_relocations_with_minor_problems_and_stub_only_coverage():
    image = Image(extra=[SectionSpec(".code2", b"\x90" * 0x800, 0, SCN_CODE)])
    text = image.rva[".text"]
    image.pointer(text + 0x10, image.base + text)
    rdata = image.rva[".rdata"]
    image.write(rdata, struct.pack("<IIHH", text + 0x8, 12, (10 << 12) | 0x8, 0))  # not page-aligned
    image.directory(5, rdata, 12)
    result = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    assert any("has problems: the block" in note and "not page-aligned" in note for note in result.warnings)
    assert any("probably describe a packer's stub" in note for note in result.warnings)
    assert "unusable" not in " ".join(result.warnings) and not result.relocations_stripped


def _tls_image():
    image = Image(rdata=0x800, extra=[SectionSpec(".code2", b"\x90" * 0x800, 0, SCN_CODE)])
    text, code2, rdata = image.rva[".text"], image.rva[".code2"], image.rva[".rdata"]
    directory, array = rdata + 0x300, rdata + 0x340
    image.write(directory, struct.pack("<QQQQII", 0, 0, image.base + image.rva[".data"], image.base + array, 0, 0))
    for index, value in enumerate([image.base + text + 0x10, image.base + code2 + 0x20, 0]):
        image.pointer(array + 8 * index, value)
    image.directory(9, directory, 40)
    return image, array, text, code2


def test_tls_callbacks_in_the_stub_section_are_reported_or_removed():
    image, array, text, code2 = _tls_image()
    kept = rebuild_pe(image.bytes(), None, image.base, oep=code2, options=RebuildOptions(rebuild_imports=False))
    assert len(kept.tls.callbacks) == 2 and kept.tls_removed == ()
    assert any("1 TLS callback(s) lie in section '.text'" in note for note in kept.warnings)
    outside = rebuild_pe(
        image.bytes(), None, image.base, oep=code2, options=RebuildOptions(rebuild_imports=False, tls_callbacks=TLS_CLEAR_OUTSIDE_ENTRY)
    )
    assert [callback.section for callback in outside.tls_removed] == [".text"]
    mapped = map_pe(outside.data)
    assert struct.unpack_from("<QQ", mapped, array) == (image.base + code2 + 0x20, 0)
    cleared = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False, tls_callbacks=TLS_CLEAR))
    assert len(cleared.tls_removed) == 2 and struct.unpack_from("<Q", map_pe(cleared.data), array) == (0,)
    same = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    assert not any("TLS callback" in note for note in same.warnings)  # the entry point is the header's


def _many_tls_image(count, *, outside=1):
    """An image whose TLS array holds ``count`` callbacks: the first
    ``outside`` in .text, the rest in .code2."""
    image = Image(rdata=align(8 * count + 0x400, 0x200), extra=[SectionSpec(".code2", b"\x90" * 0x800, 0, SCN_CODE)])
    text, code2, rdata = image.rva[".text"], image.rva[".code2"], image.rva[".rdata"]
    directory, array = rdata + 0x100, rdata + 0x200
    image.write(directory, struct.pack("<QQQQII", 0, 0, image.base + image.rva[".data"], image.base + array, 0, 0))
    for index in range(count):
        image.pointer(array + 8 * index, image.base + (text if index < outside else code2) + 0x10)
    image.pointer(array + 8 * count, 0)
    image.directory(9, directory, 40)
    return image, array, code2


def _live_callbacks(data, array):
    mapped, count = map_pe(data), 0
    while struct.unpack_from("<Q", mapped, array + 8 * count)[0]:
        count += 1
    return count


def test_tls_callbacks_past_the_cap_are_reported_and_never_disabled():
    image, array, code2 = _many_tls_image(300)
    options = RebuildOptions(rebuild_imports=False, tls_callbacks=TLS_CLEAR_OUTSIDE_ENTRY)
    result = rebuild_pe(image.bytes(), None, image.base, oep=code2, options=options)
    assert result.tls.truncated and len(result.tls.callbacks) == 256
    assert any(note.startswith("TLS directory: more than 256 TLS callbacks (at least 257)") for note in result.warnings)
    assert any("TLS callback policy was not applied" in note and "at least 257" in note for note in result.warnings)
    assert result.tls_removed == () and _live_callbacks(result.data, array) == 300  # nothing was cut off
    markdown = render_rebuild_markdown(result)
    assert "and more (at least 257; only the first 256 were read)" in markdown
    cleared = rebuild_pe(image.bytes(), None, image.base, options=replace(options, tls_callbacks=TLS_CLEAR))
    assert len(cleared.tls_removed) == 256 and _live_callbacks(cleared.data, array) == 0
    assert any(note == "at least 257 TLS callback(s) were removed" for note in cleared.warnings)
    assert "; at least 257 removed" in render_rebuild_text(cleared)


def test_tls_policy_that_cannot_be_applied_is_noted():
    image, array, text, code2 = _tls_image()
    options = RebuildOptions(rebuild_imports=False, tls_callbacks=TLS_CLEAR_OUTSIDE_ENTRY)
    result = rebuild_pe(image.bytes(), None, image.base, oep=0x10, options=options)  # the entry point is in the headers
    assert result.tls_removed == () and _live_callbacks(result.data, array) == 2
    assert any("TLS callback policy was not applied" in note and "in no section" in note for note in result.warnings)
    kept = rebuild_pe(image.bytes(), None, image.base, oep=0x10, options=RebuildOptions(rebuild_imports=False))
    assert not any("policy was not applied" in note for note in kept.warnings)


def _config_image(*, cookie=0x1234_5678_9ABC, check=0x7FFB_0000_1000):
    image = Image(rdata=0x800)
    rdata, data, text = image.rva[".rdata"], image.rva[".data"], image.rva[".text"]
    config = rdata + 0x400
    image.write(config, struct.pack("<I", 0x94) + bytes(0x90))
    struct.pack_into("<Q", image.data, config + 0x58, image.base + data + 0x40)
    image.pointer(data + 0x40, cookie)
    struct.pack_into("<Q", image.data, config + 0x70, image.base + rdata + 0x600)
    image.pointer(rdata + 0x600, check)
    struct.pack_into("<I", image.data, config + 0x90, 0x100)
    image.directory(10, config, 0x94)
    image.write(text + 0x20, b"\xCC\xC3")
    return image, data + 0x40, rdata + 0x600, text + 0x21


def test_security_cookie_and_cfg_pointers_are_restored():
    image, cookie, check, ret = _config_image()
    result = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    mapped = map_pe(result.data)
    assert struct.unpack_from("<Q", mapped, cookie)[0] == COOKIE_DEFAULT_64 and result.cookie_reset
    assert struct.unpack_from("<Q", mapped, check)[0] == image.base + ret
    assert result.cfg_restored == ("GuardCFCheckFunctionPointer",)
    assert any("security cookie held its run-time value" in note for note in result.warnings)
    untouched = rebuild_pe(
        image.bytes(), None, image.base,
        options=RebuildOptions(rebuild_imports=False, reset_security_cookie=False, restore_cfg_pointers=False),
    )
    mapped = map_pe(untouched.data)
    assert struct.unpack_from("<Q", mapped, cookie)[0] == 0x1234_5678_9ABC and not untouched.cookie_reset
    assert any("still hold run-time addresses" in note and "keep GUARD_CF set" in note for note in untouched.warnings)
    image.write(image.rva[".text"], b"\xCC" * 0x400)  # no ret anywhere in the code
    no_stub = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    assert no_stub.cfg_restored == () and any("still hold run-time addresses" in note for note in no_stub.warnings)


def test_load_config_problems_are_noted():
    image, cookie, check, ret = _config_image()
    config = image.rva[".rdata"] + 0x400
    struct.pack_into("<Q", image.data, config + 0x58, 0x10)  # the cookie VA is below the image
    struct.pack_into("<Q", image.data, config + 0x70, image.base + 0x7000_0000)  # the CFG slot is past its end
    result = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    assert not result.cookie_reset and result.cfg_restored == ()
    assert "load config: the security cookie at 0x10 is outside the image; it was left unchanged" in result.warnings
    assert any(
        note.startswith("load config: GuardCFCheckFunctionPointer points to") and "outside the image" in note
        for note in result.warnings
    )


def test_cfg_pointers_of_other_machines_keep_their_run_time_addresses():
    image, cookie, check, ret = _config_image()
    e_lfanew = struct.unpack_from("<I", image.data, 0x3C)[0]
    struct.pack_into("<H", image.data, e_lfanew + 4, MACHINE_ARM64)  # C3 / FF E0 are no ret or jmp there
    result = rebuild_pe(image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False))
    assert result.cfg_restored == ()
    assert struct.unpack_from("<Q", map_pe(result.data), check)[0] == 0x7FFB_0000_1000
    assert any("CFG pointers were not repaired" in note and "ARM64" in note for note in result.warnings)
    assert any("still hold run-time addresses" in note for note in result.warnings)
    assert not any("equivalent stubs" in note for note in result.warnings)


def test_overlay_is_appended():
    process = make_process()
    result = rebuild_pe(process.image, process.module_exports(), process.main_base, overlay=b"OVERLAY!")
    assert result.data.endswith(b"OVERLAY!") and result.overlay_size == 8
    assert result.header.checksum == pe_checksum(result.data)
    assert parse_imports(result.data)  # the import directory is still read from the sections


def test_empty_directories_are_filled_from_the_disk_headers():
    image = Image(dll=True)
    rdata = image.rva[".rdata"]
    image.write(rdata, b"EXPORTS!")
    disk = parse_pe_header(image.bytes())
    disk = replace(disk, data_directories=[DataDirectory(rdata, 0x40)] + list(disk.data_directories[1:]))
    header, notes, filled = fill_empty_directories(parse_pe_header(image.bytes()), disk, image.bytes())
    assert header.directory(DIR_EXPORT) == DataDirectory(rdata, 0x40) and filled == ["Export"]
    assert "taken from the headers on disk" in notes[0]
    empty = replace(disk, data_directories=[DataDirectory(rdata + 0x200, 0x40)] + list(disk.data_directories[1:]))
    assert fill_empty_directories(parse_pe_header(image.bytes()), empty, image.bytes())[2] == []  # zeros in memory
    outside = replace(disk, data_directories=[DataDirectory(0x7FFF0000, 0x40)] + list(disk.data_directories[1:]))
    assert fill_empty_directories(parse_pe_header(image.bytes()), outside, image.bytes())[2] == []
    result = rebuild_pe(image.bytes(), None, image.base, disk_header=disk, options=RebuildOptions(rebuild_imports=False))
    assert result.directories_filled == ("Export",) and result.header.directory(DIR_EXPORT).rva == rdata
    off = rebuild_pe(image.bytes(), None, image.base, disk_header=disk,
                     options=RebuildOptions(rebuild_imports=False, fill_directories_from_disk=False))
    assert off.directories_filled == ()


def test_dump_mode_puts_lookup_values_back_into_the_iat():
    process = make_process(wipe_imports=False)
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    directory = header.directory(1).rva
    struct.pack_into("<II", image, directory + 4, 0xFFFFFFFF, 0xFFFFFFFF)  # "bound" time stamp and chain
    optional = header.optional_header_offset
    struct.pack_into("<II", image, optional + 112 + DIR_BOUND_IMPORT * 8, 0x300, 0x20)
    result = rebuild_pe(bytes(image), None, process.main_base, options=RebuildOptions(rebuild_imports=False))
    assert result.lookup_values_restored == len(process.expected)
    assert {entry.rva: (entry.module, entry.name) for entry in parse_imports(result.data)} == process.expected
    mapped = map_pe(result.data)
    for rva in process.expected:
        assert struct.unpack_from("<Q", mapped, rva)[0] < 0x80000000  # a hint/name RVA, not an address
    assert struct.unpack_from("<II", mapped, directory + 4) == (0, 0)
    assert not result.header.directory(DIR_BOUND_IMPORT).is_present
    assert any("Bound Import directory was cleared" in note for note in result.warnings)


def test_dump_mode_warns_about_descriptors_without_lookup_tables():
    process = make_process(wipe_imports=False)
    image = bytearray(process.image)
    directory = parse_pe_header(process.image).directory(1).rva
    struct.pack_into("<I", image, directory, 0)  # OriginalFirstThunk = 0
    result = rebuild_pe(bytes(image), None, process.main_base, options=RebuildOptions(rebuild_imports=False))
    assert any("has no OriginalFirstThunk" in note and "use Rebuild PE" in note for note in result.warnings)


RESOLVED = 0x7FFA00001000
NO_LOOKUP = "has no OriginalFirstThunk"


def _descriptors_without_lookup(count, dlls, *, bss=0):
    """An image whose import directory holds ``count`` descriptors without an
    OriginalFirstThunk, naming ``dlls`` in turn and sharing one FirstThunk
    slot that holds a resolved address; ``bss`` adds a section of that many
    zero-filled bytes (no file data) to make the image large."""
    extra = [SectionSpec(".bss", b"", bss, SCN_BSS)] if bss else None
    table = (count + 1) * 20
    image = Image(rdata=align(table + 0x100, 0x200), extra=extra)
    rdata, data = image.rva[".rdata"], image.rva[".data"]
    names, position = [], rdata + table
    for dll in dlls:
        image.write(position, dll.encode() + b"\x00")
        names.append(position)
        position += len(dll) + 1
    for index in range(count):
        image.write(rdata + 20 * index, struct.pack("<IIIII", 0, 0, 0, names[index % len(dlls)], data))
    image.pointer(data, RESOLVED)
    image.directory(1, rdata, table)
    return image


class _CountingImage(bytearray):
    """A bytearray that counts how often it is copied with ``bytes()``."""

    copies = 0

    def __bytes__(self) -> bytes:
        self.copies += 1
        return memoryview(self).tobytes()


def test_dump_mode_reads_the_iat_in_place_and_reports_each_dll_once():
    image = _descriptors_without_lookup(4096, ("a.dll", "B.dll", "A.DLL"))
    header = parse_pe_header(image.bytes())
    counted = _CountingImage(image.bytes())
    notes = []
    assert rebuild._restore_lookup_values(counted, header, notes) == 0
    assert counted.copies == 1  # the directory is parsed from one copy; slots are not read from a copy each
    assert notes == [
        f"the import descriptor of {dll} has no OriginalFirstThunk and its IAT holds resolved addresses, "
        "which the loader would read as names; use Rebuild PE to rebuild the imports instead"
        for dll in ("a.dll", "B.dll")
    ]
    image.pointer(image.rva[".data"], image.rva[".rdata"])  # an RVA in the image: a hint/name entry, as on disk
    quiet = []
    assert rebuild._restore_lookup_values(bytearray(image.bytes()), header, quiet) == 0 and quiet == []
    image.pointer(image.rva[".data"], RESOLVED)
    result = rebuild_pe(
        image.bytes(), None, image.base, options=RebuildOptions(rebuild_imports=False), is_cancelled=lambda: False
    )
    assert sum(NO_LOOKUP in note for note in result.warnings) == 2  # one per DLL, not one per descriptor (4096)
    assert result.lookup_values_restored == 0


def test_dump_mode_with_many_descriptors_in_a_large_image_is_fast_and_cancellable(monkeypatch):
    image = _descriptors_without_lookup(4096, ("a.dll",), bss=16 << 20)
    data = image.bytes()
    assert len(data) > 16 << 20
    options = RebuildOptions(rebuild_imports=False)
    started = time.process_time()
    result = rebuild_pe(data, None, image.base, options=options)
    # A coarse algorithmic bound in CPU time: one image copy per descriptor took about 35 s.
    if os.environ.get("PE_REBUILDER_PERF"):
        assert time.process_time() - started < 30
    assert sum(NO_LOOKUP in note for note in result.warnings) == 1
    reads = []
    original = rebuild.slot_value

    def spy(*args):
        reads.append(args[1])
        return original(*args)

    monkeypatch.setattr(rebuild, "slot_value", spy)
    with pytest.raises(Cancelled):
        rebuild_pe(data, None, image.base, options=options, is_cancelled=lambda: True)
    assert reads == []  # the descriptor loop stops at once instead of finishing first


def test_entry_point_in_a_stub_section_is_reported():
    image = Image(extra=[SectionSpec(".code2", b"\x90" * 0x2000, 0, SCN_CODE)])
    exports = {"k.dll": {0x7FFA00001000: "F", 0x7FFA00001010: "G"}}
    data = image.rva[".data"]
    image.pointer(data, 0x7FFA00001000)
    image.pointer(data + 8, 0x7FFA00001010)
    result = rebuild_pe(image.bytes(), exports, image.base, oep_source="", inputs=[("Module", "x")])
    assert any("most code is in section '.code2'" in note for note in result.warnings)
    assert result.entry_point_source == "the header's AddressOfEntryPoint" and result.inputs == (("Module", "x"),)
    picked = rebuild_pe(image.bytes(), exports, image.base, oep=image.rva[".code2"], oep_source="picked")
    assert not any("most code" in note for note in picked.warnings) and picked.entry_point_source == "picked"
    given = rebuild_pe(image.bytes(), exports, image.base, oep=image.rva[".code2"])
    assert given.entry_point_source == "given by the caller"


def test_delay_load_slots_are_reset_in_the_file():
    image = Image()
    rdata, data, text = image.rva[".rdata"], image.rva[".data"], image.rva[".text"]
    slots = add_delay_import(
        image, descriptor=rdata, dll="WINHTTP.dll", functions=["WinHttpOpen"], iat=data,
        names_table=rdata + 0x100, strings=rdata + 0x200, module_handle=data + 0x80,
    )
    image.write(text + 0x40, b"\x48\x8D\x05" + rip_disp(text + 0x47, slots[0]) + b"\xE9" + bytes(4))
    image.pointer(slots[0], 0x7FFA50001000)
    image.pointer(data + 0x80, 0x7FFA50000000)
    exports = {"WINHTTP.dll": {0x7FFA50001000: "WinHttpOpen"}}
    result = rebuild_pe(image.bytes(), exports, image.base)
    mapped = map_pe(result.data)
    assert struct.unpack_from("<Q", mapped, slots[0])[0] == image.base + text + 0x40
    assert struct.unpack_from("<Q", mapped, data + 0x80)[0] == 0
    assert result.import_table is None and "no IAT slots matched" in result.import_problem


def test_extended_virtual_sizes_and_invalid_policies():
    process = make_process()
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    text = header.sections[0]
    image[text.vaddr + 0x200 : text.vaddr + 0x204] = b"LATE"
    result = rebuild_pe(bytes(image), process.module_exports(), process.main_base)
    assert result.header.sections[0].vsize == 0x204
    assert any("VirtualSize extended" in note for note in result.warnings)
    off = rebuild_pe(bytes(image), process.module_exports(), process.main_base,
                     options=RebuildOptions(extend_virtual_size=False))
    assert off.header.sections[0].vsize == text.vsize
    for options in (RebuildOptions(relocations="never"), RebuildOptions(tls_callbacks="sometimes")):
        with pytest.raises(BuildError):
            rebuild_pe(process.image, process.module_exports(), process.main_base, options=options)
