"""bn_adapter: choosing the image, headers, overlays, exports and annotations."""

from __future__ import annotations

import json
import os
import struct
from dataclasses import replace

import binaryninja as bn
import pytest
from binaryninja import debugger

from _scenario import DLL_EXPORTS, make_process
from test_core_apiset import CONTRACTS, schema
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder.core.errors import ParseError
from pe_rebuilder.core.import_builder import parse_imports
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.module_map import ModuleSpec, dump_module_map, parse_module_map
from pe_rebuilder.core.pe_parser import parse_pe_header
from pe_rebuilder.core.rebuild import RebuildOptions

MAIN_PATH = "C:\\samples\\packed.exe"


def _modules(process, *, main_name="packed.exe"):
    modules = [debugger.DebugModule(MAIN_PATH, main_name, process.main_base, process.main.size_of_image)]
    for dll, (built, base, _) in process.dlls.items():
        modules.append(debugger.DebugModule(f"Z:\\nonexistent\\System32\\{dll}", dll, base, built.size_of_image))
    return modules


def _live(process=None, *, main_name="packed.exe", extra_regions=(), **attach):
    process = process or make_process()
    regions = process.regions() + list(extra_regions)
    view = bn.FakeBinaryView(regions, file=bn.FakeFileMetadata("C:\\db\\packed.exe.bndb", MAIN_PATH))
    debugger.attach(view, modules=_modules(process, main_name=main_name), **attach)
    return process, view


# ---------------------------------------------------------------- image source


def test_a_stored_base_selects_the_module_while_debugging():
    process = make_process()
    static_base = 0x140000000  # a static view that is not rebased: it shows the file's headers there
    process, view = _live(process, main_name="renamed.exe", extra_regions=[(static_base, process.main.data)])
    view._image_base = static_base
    with pytest.raises(adapter.AdapterError) as error:
        adapter.image_source(view)
    message = str(error.value)
    assert "no module matching this view" in message and f"renamed.exe at {process.main_base:#x}" in message
    assert "Rebuild Module..." in message and "Set Module Base..." in message
    adapter.save_state(view, base=process.main_base)
    source = adapter.image_source(view)  # another name, but the headers of this view's module
    assert source.live and source.kind == "view" and source.load_base == process.main_base
    assert source.name == "renamed.exe" and source.view_base == static_base and source.annotation_base == static_base
    assert dict(adapter._inputs(view, source, None, (), None, ()))["Module base"].startswith("set with Set Module Base")


def test_a_stored_base_of_another_module_is_not_this_views_module():
    """The base of KERNEL32 set for packed.exe's static view selects KERNEL32
    as another module: nothing of the view (addresses, file, overlay,
    overrides, entry point) applies to it."""
    process = make_process()
    static_base = 0x140000000
    disk = bn.FakeBinaryView([(0, process.main.data + b"EXE-OVERLAY")], view_type="Raw")
    view = bn.FakeBinaryView(
        process.regions() + [(static_base, process.main.data)], parent=disk,
        file=bn.FakeFileMetadata("C:\\db\\packed.exe.bndb", MAIN_PATH),
    )
    view._image_base = static_base
    debugger.attach(view, modules=_modules(process))
    kernel_base = process.dlls["KERNEL32.dll"][1]
    adapter.save_state(view, base=kernel_base, oep_rva=0x1010)
    adapter.store_text(view, adapter.OVERRIDES_KEY, json.dumps(
        {"format": "pe-rebuilder-import-overrides", "version": 1, "slots": {"0x1000": "drop"}}
    ))
    source = adapter.image_source(view)
    assert source.kind == "module" and source.name == "KERNEL32.dll" and source.load_base == kernel_base
    assert source.view_base is None and source.annotation_base == kernel_base  # not exe_base + dll_rva
    assert source.base_set_by_hand and "is where KERNEL32.dll is loaded, which is not this view's module" in source.notes[0]
    assert adapter.overrides_for(view, source) == (None, "")  # the EXE's overrides stay with the EXE
    assert adapter._original_overlay(view, source)[0] == b""  # not the EXE's overlay
    with pytest.raises(adapter.AdapterError, match="no PE file on disk"):
        adapter.read_header(view, source, header_source=adapter.HEADER_DISK)  # not the EXE's headers
    result = adapter.rebuild_view(view, source, options=RebuildOptions(), append_overlay=True)
    assert result.image_base == kernel_base and not result.data.endswith(b"EXE-OVERLAY")
    assert not result.directories_filled
    adapter.annotate_slots(view, source, [IATEntry(0x10, "x.dll", "F")])
    assert view.get_symbol_at(static_base + 0x10) is None  # nothing is written into the EXE's view
    assert view.get_symbol_at(kernel_base + 0x10) is not None  # but into the process at the DLL's address
    # The view's own module is still recognised by its load address alone.
    adapter.save_state(view, base=process.main_base)
    assert adapter.image_source(view).kind == "view"
    view._image_base = process.main_base  # a rebased view: the module at the view's base is its own
    renamed = bn.FakeBinaryView(process.regions(), file=bn.FakeFileMetadata("x.bndb", "C:\\other.exe"))
    debugger.attach(renamed, modules=_modules(process))
    adapter.save_state(renamed, base=process.main_base)
    assert adapter.image_source(renamed).kind == "view"  # loaded at the view's base
    adapter.save_state(renamed, base=kernel_base)
    assert adapter.image_source(renamed).kind == "module"
    assert adapter.is_own_module(renamed, adapter.LoadedModule("gone.dll", 0x10000)) is False  # unreadable headers


def test_a_stored_base_without_a_module_is_a_pe_image_or_stale():
    process = make_process()
    manual_base = 0x7FF7_0000_0000
    process, view = _live(process, extra_regions=[(manual_base, process.image)])
    adapter.save_state(view, base=manual_base)  # no module there, but an MZ header: a PE mapped by hand
    manual = adapter.image_source(view)
    assert manual.kind == "address" and manual.read_address == manual_base and manual.view_base is None
    assert manual.base_set_by_hand and manual.notes == ()
    adapter.save_state(view, base=0x7FF7_5000_0000)  # nothing at all there: a base from an earlier session
    stale = adapter.image_source(view)
    assert stale.kind == "view" and stale.load_base == process.main_base and not stale.base_set_by_hand
    assert "matches no module or PE image of this process" in stale.notes[0]
    result = adapter.rebuild_view(view, stale, options=RebuildOptions())
    assert result.warnings[0] == stale.notes[0]
    assert adapter.image_source(view, base=0x1230000).kind == "address"  # an explicit base is always used


def test_the_module_list_in_the_error_is_bounded():
    process = make_process()
    view = bn.FakeBinaryView(process.regions(), file=bn.FakeFileMetadata("x.bndb", "C:\\other.exe"))
    view._image_base = 0x1000
    many = [debugger.DebugModule(f"C:\\m{index}.dll", f"m{index}.dll", 0x10000000 + index * 0x10000, 0x1000)
            for index in range(20)]
    debugger.attach(view, modules=many)
    with pytest.raises(adapter.AdapterError, match="and 8 more"):
        adapter.image_source(view)


def test_raw_views_while_debugging_have_no_view_base():
    process = make_process()
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw", file=bn.FakeFileMetadata("x.bndb", MAIN_PATH))
    debugger.attach(raw, modules=_modules(process))
    source = adapter.image_source(raw)
    assert source.live and source.view_base is None and source.annotation_base == process.main_base


def test_other_modules_and_images_at_an_address():
    process, view = _live()
    user32 = next(module for module in adapter.debugger_modules(debugger.DebuggerController(view)) if module.name == "USER32.dll")
    source = adapter.module_source(view, user32)
    assert source.kind == "module" and source.load_base == user32.base and source.view_base is None
    assert adapter.default_output_name(view, parse_pe_header(process.dlls["USER32.dll"][0].data), source) == "USER32_rebuilt.dll"
    at = adapter.address_source(view, process.main_base)
    assert at.kind == "address" and at.live and at.name == f"image_{process.main_base:x}"
    with pytest.raises(adapter.AdapterError, match="no PE image"):
        adapter.address_source(view, process.main_base + 0x1000)
    with pytest.raises(adapter.AdapterError, match="not an address"):
        adapter.address_source(view, -1)
    offline = bn.FakeBinaryView([(0x10000, process.image)], view_type="Raw")
    local = adapter.address_source(offline, 0x10000)
    assert not local.live and local.read_address == 0x10000 and local.load_base == process.main_base
    assert local.view_base == 0x10000
    junk = bn.FakeBinaryView([(0x10000, b"MZ" + bytes(0x100))], view_type="Raw")
    assert adapter.address_source(junk, 0x10000).load_base == 0x10000
    _, unattached = _live()
    debugger.reset()
    with pytest.raises(adapter.AdapterError, match="not connected"):
        adapter.module_source(unattached, user32)


def test_debugger_ip_and_pe_detection():
    process, view = _live(ip=0x7FF612341010)
    assert adapter.debugger_ip(view) == 0x7FF612341010
    _, stopped = _live(ip=0)
    assert adapter.debugger_ip(stopped) is None
    offline = bn.FakeBinaryView([(0, process.image)], view_type="Raw")
    assert adapter.debugger_ip(offline) is None
    assert adapter.looks_like_pe(view) and adapter.looks_like_pe(offline)
    assert not adapter.looks_like_pe(bn.FakeBinaryView([(0, b"\x7fELF")], view_type="Raw"))
    assert not adapter.looks_like_pe(bn.FakeBinaryView([(0, b"\x7fELF")], view_type="ELF"))
    assert not adapter.looks_like_pe(object())

    class Broken:
        @property
        def ip(self):
            raise RuntimeError("running")

    debugger.attach(offline, modules=[])
    original = debugger.DebuggerController.ip
    try:
        debugger.DebuggerController.ip = Broken.ip  # type: ignore[assignment]
        assert adapter.debugger_ip(offline) is None
    finally:
        debugger.DebuggerController.ip = original  # type: ignore[assignment]


# --------------------------------------------------------------------- headers


def _with_disk_file(process, *, damaged=False, overlay=b""):
    image = bytearray(process.image)
    if damaged:
        image[:0x200] = bytes(0x200)
    disk = bn.FakeBinaryView([(0, process.main.data + overlay)], view_type="Raw")
    view = bn.FakeBinaryView([(process.main_base, bytes(image))], parent=disk, file=bn.FakeFileMetadata("x.bndb", MAIN_PATH))
    return view, adapter.ImageSource(view, process.main_base, process.main_base, view_base=process.main_base)


def test_header_source_modes():
    process = make_process()
    view, source = _with_disk_file(process, damaged=True)
    header, notes = adapter.read_header(view, source)
    assert "file on disk were used" in notes[0]
    with pytest.raises(adapter.AdapterError, match="set Header Source to auto or disk"):
        adapter.read_header(view, source, header_source=adapter.HEADER_MEMORY)
    disk, notes = adapter.read_header(view, source, header_source=adapter.HEADER_DISK)
    assert disk.entry_point == process.main.entry_rva and "Header Source: disk" in notes[0]
    other = adapter.ImageSource(view, process.main_base, process.main_base, kind="module")
    with pytest.raises(adapter.AdapterError, match="no PE file on disk"):
        adapter.read_header(view, other, header_source=adapter.HEADER_DISK)
    with pytest.raises(adapter.AdapterError, match="not a PE header"):
        adapter.read_header(view, other)  # another module never uses this view's file


def test_the_overlay_of_the_file_on_disk_is_appended():
    process = make_process()
    view, source = _with_disk_file(process, overlay=b"INSTALLER-PAYLOAD")
    debugger.attach(view, modules=_modules(process))
    regions = [(base, image) for _, base, image in process.dlls.values()]
    for start, data in regions:
        view._regions.append((start, bytearray(data)))
    view._regions.sort(key=lambda item: item[0])
    view._starts = [start for start, _ in view._regions]
    live = adapter.image_source(view)
    result = adapter.rebuild_view(view, live, options=RebuildOptions(), append_overlay=True)
    assert result.data.endswith(b"INSTALLER-PAYLOAD") and result.overlay_size == len(b"INSTALLER-PAYLOAD")
    plain = adapter.rebuild_view(view, live, options=RebuildOptions())
    assert plain.overlay_size == 0
    module = adapter.module_source(view, adapter.debugger_modules(debugger.DebuggerController(view))[1])
    module = replace(module, modules=tuple(replace(item, path="") for item in module.modules))
    assert adapter._original_overlay(view, module) == (b"", ["no overlay was appended: no file on disk is known for USER32.dll"])
    assert adapter._original_overlay(bn.FakeBinaryView([(0, b"")]), source) == (
        b"", ["no overlay was appended: no file on disk is known for the module"]
    )


def test_overlay_fallbacks_and_their_notes(tmp_path):
    """Without a Raw view of the original file the overlay comes from the
    module's path or the view's file, and a missing overlay is always noted."""
    process = make_process()
    built, base, image = process.dlls["USER32.dll"]
    header = parse_pe_header(image)
    dll_file = tmp_path / "unpacked.dll"
    dll_file.write_bytes(built.data + b"DLL-OVERLAY")
    _, view = _live(process)
    modules = tuple(replace(module, path=str(dll_file)) if module.name == "USER32.dll" else module
                    for module in adapter.debugger_modules(debugger.DebuggerController(view)))
    source = adapter.ImageSource(view, base, base, 0, True, modules, None, "USER32.dll", "module")
    assert adapter._original_overlay(view, source, header) == (b"DLL-OVERLAY", [f"the overlay was taken from {dll_file}"])
    result = adapter.rebuild_view(view, source, options=RebuildOptions(), append_overlay=True)
    assert result.data.endswith(b"DLL-OVERLAY") and f"the overlay was taken from {dll_file}" in result.warnings
    # A file of another module (other SizeOfImage) is not used.
    other = parse_pe_header(process.main.data)
    data, notes = adapter._original_overlay(view, source, other)
    assert data == b"" and "is not the file of this module" in notes[0]
    # Problems with the file are reported.
    missing = replace(source, modules=tuple(replace(module, path=str(tmp_path / "gone.dll")) for module in modules))
    data, notes = adapter._original_overlay(view, missing, header)
    assert data == b"" and notes[0].startswith("no overlay was appended: ") and "gone.dll cannot be read" in notes[0]
    (tmp_path / "text.dll").write_bytes(b"not a PE")
    junk = replace(source, modules=tuple(replace(module, path=str(tmp_path / "text.dll")) for module in modules))
    assert "is not a PE file" in adapter._original_overlay(view, junk, header)[1][0]
    # A PE image found at an address has no file.
    at = adapter.address_source(view, process.main_base)
    assert adapter._original_overlay(view, at) == (
        b"", [f"no overlay was appended: {at.name} is a PE image found in memory, which has no file on disk"]
    )
    # A PE view without a reachable Raw view falls back to the file it was opened from.
    exe_file = tmp_path / "packed.exe"
    exe_file.write_bytes(process.main.data + b"EXE-OVERLAY")
    alone = bn.FakeBinaryView([(process.main_base, process.image)], file=bn.FakeFileMetadata("x.bndb", str(exe_file)))
    own = adapter.image_source(alone)
    assert adapter._original_overlay(alone, own, parse_pe_header(process.image)) == (
        b"EXE-OVERLAY", [f"the overlay was taken from {exe_file}"]
    )
    no_overlay = tmp_path / "plain.exe"
    no_overlay.write_bytes(process.main.data)
    plain = bn.FakeBinaryView([(process.main_base, process.image)], file=bn.FakeFileMetadata("x.bndb", str(no_overlay)))
    assert adapter._original_overlay(plain, adapter.image_source(plain)) == (b"", [])  # a file without an overlay
    # A dump opened as a Raw view is not the original file.
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw", file=bn.FakeFileMetadata("d.bndb", str(exe_file)))
    data, notes = adapter._original_overlay(raw, adapter.image_source(raw))
    assert data == b"" and "memory dump opened as a Raw view" in notes[0]
    # Without Append Overlay nothing is said.
    assert not any("overlay" in note for note in adapter.rebuild_view(view, source, options=RebuildOptions()).warnings)


def test_overlay_files_that_are_too_large(tmp_path, monkeypatch):
    process = make_process()
    dll_file = tmp_path / "big.dll"
    dll_file.write_bytes(process.main.data)
    monkeypatch.setattr(adapter, "MAX_IMAGE_SIZE", 0x100)
    data, reason = adapter._overlay_from_file(str(dll_file), None)
    assert data is None and "is larger than 0x100 bytes" in reason


def test_overlay_edge_cases(monkeypatch):
    process = make_process()
    view, source = _with_disk_file(process, overlay=b"X")
    monkeypatch.setattr(bn.FakeBinaryView, "length", property(lambda self: adapter.MAX_IMAGE_SIZE + 1))
    data, notes = adapter._original_overlay(view, source)
    assert data == b"" and "larger than" in notes[0]
    monkeypatch.setattr(bn.FakeBinaryView, "length", property(lambda self: 0))
    monkeypatch.setattr(bn.FakeBinaryView, "end", property(lambda self: 0))
    assert adapter._original_overlay(view, source) == (b"", [])
    monkeypatch.undo()
    monkeypatch.setattr(adapter, "find_overlay", lambda data: (_ for _ in ()).throw(ParseError("bad")))
    assert adapter._original_overlay(view, source) == (b"", [])


# --------------------------------------------------------------------- exports


def _teb_and_schema():
    teb, peb, schema_address = 0x7FF7_F000_0000, 0x7FF7_F000_1000, 0x7FF7_F000_2000
    data = schema(CONTRACTS)
    regions = [
        (teb, bytes(0x60) + struct.pack("<Q", peb)),
        (peb, bytes(0x68) + struct.pack("<Q", schema_address)),
        (schema_address, data),
    ]
    return teb, regions


def test_api_sets_come_from_the_debugged_process():
    teb, regions = _teb_and_schema()
    process, view = _live(extra_regions=regions, registers={"gsbase": teb})
    source = adapter.image_source(view)
    collection = adapter.collect_exports(view, source, use_api_sets=True, pointer_size=8)
    assert collection.api_sets.startswith("the debugged process (PEB ApiSetMap, 4 contracts)")
    assert collection.source.startswith("the debugger (3 modules")
    schema_table, _ = adapter._api_sets(view, source, 8)
    assert schema_table["api-ms-win-crt-runtime-l1-1"] == "ucrtbase.dll"


@pytest.mark.parametrize(
    "registers, regions",
    [
        ({}, []),
        ({"gsbase": 0x7FF7_F000_0000}, []),  # TEB unreadable
        ({"gsbase": 0x7FF7_F000_0000}, [(0x7FF7_F000_0000, bytes(0x60) + struct.pack("<Q", 0x7FF7_F000_1000)),
                                         (0x7FF7_F000_1000, bytes(0x70))]),  # no ApiSetMap
        ({"gsbase": 0x7FF7_F000_0000}, [(0x7FF7_F000_0000, bytes(0x60) + struct.pack("<Q", 0x7FF7_F000_1000)),
                                         (0x7FF7_F000_1000, bytes(0x68) + struct.pack("<Q", 0x7FF7_F000_2000)),
                                         (0x7FF7_F000_2000, struct.pack("<II", 6, 0x10))]),  # size too small
        ({"gsbase": 0x7FF7_F000_0000}, [(0x7FF7_F000_0000, bytes(0x60) + struct.pack("<Q", 0x7FF7_F000_1000)),
                                         (0x7FF7_F000_1000, bytes(0x68) + struct.pack("<Q", 0x7FF7_F000_2000)),
                                         (0x7FF7_F000_2000, struct.pack("<II", 6, 0x100))]),  # truncated
        ({"gsbase": 0x7FF7_F000_0000}, [(0x7FF7_F000_0000, bytes(0x60) + struct.pack("<Q", 0x7FF7_F000_1000)),
                                         (0x7FF7_F000_1000, bytes(0x68) + struct.pack("<Q", 0x7FF7_F000_2000)),
                                         (0x7FF7_F000_2000, struct.pack("<II", 5, 0x40) + bytes(0x38))]),  # version
        ({"gsbase": 0x7FF7_F000_0000}, [(0x7FF7_F000_0000, bytes(0x60) + struct.pack("<Q", 0x7FF7_F000_1000)),
                                         (0x7FF7_F000_1000, bytes(0x68) + struct.pack("<Q", 0x7FF7_F000_2000)),
                                         (0x7FF7_F000_2000, struct.pack("<I", 6))]),  # header unreadable
    ],
)
def test_api_sets_fall_back_to_this_computer(registers, regions, monkeypatch):
    process, view = _live(extra_regions=regions, registers=registers)
    monkeypatch.setattr(adapter, "_local_api_sets", lambda: {"api-ms-win-x-l1-1": "kernelbase.dll"})
    schema_table, description = adapter._api_sets(view, adapter.image_source(view), 8)
    assert schema_table == {"api-ms-win-x-l1-1": "kernelbase.dll"} and "of this computer" in description
    monkeypatch.setattr(adapter, "_local_api_sets", lambda: None)
    assert adapter._api_sets(view, adapter.image_source(view), 8) == (
        None, "not available; API set forwarders are resolved by function name",
    )


def test_local_api_set_schema(monkeypatch, tmp_path):
    monkeypatch.delenv("SystemRoot", raising=False)
    monkeypatch.delenv("windir", raising=False)
    assert adapter._local_api_sets() is None
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    assert adapter._local_api_sets() is None  # no file
    from _pe_factory import SectionSpec, build_pe

    (tmp_path / "System32").mkdir()
    built = build_pe(dll=True, sections=[SectionSpec(".apiset", schema(CONTRACTS), 0, 0x40000040)], with_reloc=False)
    (tmp_path / "System32" / "apisetschema.dll").write_bytes(built.data)
    assert adapter._local_api_sets()["api-ms-win-core-synch-l1-2"] == "kernelbase.dll"


def test_private_memory_ranges():
    process = make_process()
    process, view = _live(
        process,
        memory_map=[
            debugger.DebugMemoryRegion(0x7FF7_1000_0000, 0x1000, execute=True),
            debugger.DebugMemoryRegion(0x7FF7_2000_0000, 0x1000, execute=False),
            debugger.DebugMemoryRegion(process.main_base, 0x1000, execute=True),  # inside a module
            debugger.DebugMemoryRegion(0x7FF7_3000_0000, 0, execute=True),
        ]
    )
    controller = debugger.DebuggerController(view)
    assert adapter._private_ranges(controller, adapter.debugger_modules(controller)) == [
        (0x7FF7_1000_0000, 0x7FF7_1000_1000)
    ]

    class Broken:
        @property
        def memory_map(self):
            raise RuntimeError("no map")

    assert adapter._private_ranges(Broken(), []) == []

    class Odd:
        memory_map = [object()]

    assert adapter._private_ranges(Odd(), []) == []


def test_stored_module_maps_and_their_report(tmp_path):
    process = make_process()
    specs = []
    for dll, (built, base, _) in process.dlls.items():
        (tmp_path / dll).write_bytes(built.data)
        specs.append(ModuleSpec(dll, base, path=dll, size=built.size_of_image))
    specs.append(ModuleSpec("gone.dll", 0x10000, path="gone.dll"))
    specs.append(ModuleSpec("overlap.dll", process.dlls["ntdll.dll"][1] + 0x10, exports={}, size=0x100))
    text = dump_module_map(specs)
    path = tmp_path / "map.json"
    path.write_text(text, encoding="utf-8")
    count, missing, overlaps = adapter.module_map_report(text, str(path))
    assert count == 5 and missing == [str(tmp_path / "gone.dll")]
    assert overlaps and "overlaps overlap.dll" in overlaps[0]
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw")
    assert not adapter.export_source_available(raw, adapter.image_source(raw))
    adapter.store_text(raw, adapter.MODULE_MAP_KEY, text)
    adapter.save_state(raw, module_map=str(path))
    assert adapter.export_source_available(raw, adapter.image_source(raw))
    os.remove(path)  # the stored copy is used, not the file
    collection = adapter.collect_exports(raw, adapter.image_source(raw))
    assert set(collection.modules) == set(process.dlls) | {"overlap.dll"}
    assert any("gone.dll" in warning for warning in collection.warnings)
    assert collection.source.startswith(f"the module map {path}")
    adapter.save_state(raw, module_map=None)
    stored_only = adapter.collect_exports(raw, adapter.image_source(raw))
    assert "(stored in the database)" in stored_only.source
    adapter.store_text(raw, adapter.MODULE_MAP_KEY, None)
    assert adapter.load_text(raw, adapter.MODULE_MAP_KEY) is None
    assert adapter.load_text(object(), adapter.MODULE_MAP_KEY) is None
    adapter.store_text(object(), "x", None)  # removing from a view without metadata is harmless


def test_module_map_from_debugger_embeds_exports():
    process, view = _live()
    ghost = debugger.DebugModule("", "ghost.dll", 0x10000, 0x1000)  # no file and nothing readable
    pathless = debugger.DebugModule("C:\\x\\nofile.dll", "nofile.dll", 0x20000, 0x1000)
    debugger.attach(view, modules=_modules(process) + [ghost, pathless])
    notes: list[str] = []
    text = adapter.module_map_from_debugger(view, notes=notes)
    specs = {spec.name: spec for spec in parse_module_map(text)}
    assert json.loads(text)["version"] == 3  # hints and aliases
    kernel = specs["KERNEL32.dll"]
    assert kernel.exports and kernel.path == "Z:\\nonexistent\\System32\\KERNEL32.dll" and kernel.size
    heap = process.addresses[("KERNEL32.dll", "HeapAlloc")]
    assert kernel.forwarded == {heap: "HeapAlloc"} and heap not in kernel.exports
    # The real hints of the exporting DLL and every name of an address (its ordinal too) are kept.
    expected_hints = {name: index for index, name in enumerate(sorted(name for name, _ in DLL_EXPORTS["KERNEL32.dll"]))}
    assert kernel.hints == expected_hints
    create = process.addresses[("KERNEL32.dll", "CreateFileW")]
    assert kernel.names(create)[0] == "CreateFileW" and any(name.startswith("#") for name in kernel.names(create))
    assert kernel.names(heap)[0] == "HeapAlloc" and len(kernel.names(heap)) == 2  # the forwarder's ordinal
    assert "ghost.dll" not in specs and specs["nofile.dll"].exports is None  # kept by path only
    assert any("ghost.dll" in note for note in notes)
    paths_only = parse_module_map(adapter.module_map_from_debugger(view, embed_exports=False))
    assert all(spec.exports is None and spec.path for spec in paths_only)
    offline = adapter.exports_from_module_map_text(text, "C:\\")
    assert {module.name for module in offline[0]} >= set(process.dlls)


def test_import_directory_usable_and_stored_oep():
    process = make_process(wipe_imports=False)
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw")
    source = adapter.image_source(raw)
    header = parse_pe_header(process.image)
    assert adapter.import_directory_usable(raw, source, header)
    wiped = make_process()
    raw = bn.FakeBinaryView([(0, wiped.image)], view_type="Raw")
    assert not adapter.import_directory_usable(raw, adapter.image_source(raw), header)
    from dataclasses import replace

    assert not adapter.import_directory_usable(raw, adapter.image_source(raw), replace(header, size_of_image=0, sections=[]))
    assert adapter.stored_oep(raw, source, 0x10000) == (None, "")
    adapter.save_state(raw, oep_rva=0x1010)
    assert adapter.stored_oep(raw, source, 0x10000) == (0x1010, "")
    assert "outside" in adapter.stored_oep(raw, source, 0x1000)[1]
    adapter.save_state(raw, oep_rva=None, oep=0x1010)  # 1.0 stored addresses
    assert adapter.stored_oep(raw, source, 0x10000) == (0x1010, "")
    adapter.save_state(raw, oep=0x7FFF_0000_0000)
    rva, note = adapter.stored_oep(raw, source, 0x10000)
    assert rva is None and "earlier session" in note


def test_scan_view_applies_overrides_and_disk_directories(tmp_path):
    process, view = _live()
    adapter.store_text(view, adapter.OVERRIDES_KEY, json.dumps(
        {"format": "pe-rebuilder-import-overrides", "version": 1, "slots": {f"{min(process.expected):#x}": "drop"}}
    ))
    analysis, notes = adapter.scan_view(view, adapter.image_source(view), options=RebuildOptions(), inputs=[("Extra", "x")])
    assert min(process.expected) not in {entry.rva for entry in analysis.entries}
    assert analysis.overrides_applied == 1 and ("Extra", "x") in analysis.inputs
    assert dict(analysis.inputs)["Export source"].startswith("the debugger")
    assert dict(analysis.inputs)["Import overrides"] == (
        "stored in the database (1 slot(s), merge mode; Clear Import Overrides stops applying them)"
    )
    assert adapter.stored_overrides(view).dropped == [min(process.expected)]
    rebuilt = adapter.rebuild_view(view, adapter.image_source(view), options=RebuildOptions())
    assert min(process.expected) not in {entry.rva for entry in parse_imports(rebuilt.data)}



def test_scan_view_fills_directories_from_the_disk_headers():
    process = make_process()
    built, base, image = process.dlls["USER32.dll"]
    memory = bytearray(image)
    header = parse_pe_header(image)
    struct.pack_into("<II", memory, header.optional_header_offset + 112, 0, 0)  # the export directory was wiped
    disk = bn.FakeBinaryView([(0, built.data)], view_type="Raw")
    view = bn.FakeBinaryView([(base, bytes(memory))], parent=disk, file=bn.FakeFileMetadata("u.bndb", "USER32.dll"))
    adapter.store_text(view, adapter.MODULE_MAP_KEY, dump_module_map([ModuleSpec("k.dll", 0x7FFA00000000, exports={0x7FFA00001000: "F"})]))
    source = adapter.image_source(view)
    analysis, notes = adapter.scan_view(view, source, options=RebuildOptions())
    assert analysis.entries == ()  # exports are known but nothing imports from k.dll: a "nothing found" report
    assert any("Export directory was empty in memory and was taken from the headers on disk" in note for note in notes)
    _, without = adapter.scan_view(view, source, options=RebuildOptions(fill_directories_from_disk=False))
    assert not any("taken from the headers on disk" in note for note in without)


def test_annotation_keeps_comments_and_counts_renamed_symbols():
    process, view = _live()
    source = adapter.image_source(view)
    slot = process.main_base + 0x3000
    view.set_comment_at(slot, "my note")
    view.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, slot, "g_handler"))
    entries = [IATEntry(0x3000, "KERNEL32.dll", "CreateFileW"), IATEntry(0x3008, "KERNEL32.dll", "CloseHandle")]
    outcome = adapter.annotate_slots(view, source, entries)
    assert (outcome.named, outcome.symbols_replaced, outcome.comments_kept) == (2, 1, 1)
    assert view.get_comment_at(slot) == "my note\nIAT: KERNEL32.dll!CreateFileW"
    again = adapter.annotate_slots(view, source, entries)  # nothing is added twice
    assert view.get_comment_at(slot) == "my note\nIAT: KERNEL32.dll!CreateFileW" and again.comments_kept == 0
    assert again.symbols_replaced == 0


def test_annotation_goes_to_the_process_view_for_other_modules():
    process, view = _live()
    data_view = bn.FakeBinaryView(process.regions())
    debugger.attach(view, modules=_modules(process), data=data_view)
    module = adapter.debugger_modules(debugger.DebuggerController(view))[1]
    source = adapter.module_source(view, module)
    adapter.annotate_slots(view, source, [IATEntry(0x10, "x.dll", "F")])
    assert data_view.get_symbol_at(module.base + 0x10) is not None and view.get_symbol_at(module.base + 0x10) is None


def test_last_scan_is_remembered_per_session():
    process, view = _live()
    assert adapter.last_scan(view) is None
    analysis, _ = adapter.scan_view(view, adapter.image_source(view), options=RebuildOptions())
    adapter.remember_scan(view, analysis, "replace")
    assert adapter.last_scan(view) == (analysis, "replace")
    adapter.remember_scan(view, analysis, "merge")
    assert adapter.last_scan(view)[1] == "merge"


def test_exports_from_a_module_map_that_is_not_utf8(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(ParseError, match="not UTF-8"):
        adapter.exports_from_module_map(str(bad))


def test_a_memory_dump_opened_as_a_pe_file_is_reported():
    process = make_process()
    dump_file = bn.FakeBinaryView([(0, process.image)], view_type="Raw")  # the file is the memory image
    wrong = bn.FakeBinaryView([(0x140000000, process.main.data)], parent=dump_file)
    (note,) = adapter.image_source(wrong).notes
    assert "looks like a memory dump opened as a PE file" in note and "Raw view" in note
    real_file = bn.FakeBinaryView([(0, process.main.data)], view_type="Raw")
    right = bn.FakeBinaryView([(0x140000000, process.main.data)], parent=real_file)
    assert adapter.image_source(right).notes == ()
    alone = bn.FakeBinaryView([(0x140000000, process.main.data)])
    assert adapter.image_source(alone).notes == ()


# ------------------------------------------------------- damaged and old state

DEEP = "[" * 100000 + "]" * 100000
"""Nesting that exhausts the JSON decoder's recursion limit (RecursionError)."""


def test_deeply_nested_metadata_is_damaged_data_that_can_be_replaced():
    from pe_rebuilder import plugin

    process = make_process()
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw")
    raw.store_metadata(adapter.STATE_KEY, DEEP)
    raw.store_metadata(adapter.MODULE_OVERRIDES_KEY, DEEP)
    assert adapter.load_state(raw) == {}
    assert adapter._module_overrides(raw) == {} and adapter.overridden_modules(raw) == []
    assert adapter.image_source(raw).load_base == process.main_base
    assert adapter.save_state(raw, base=0x150000000) == {"base": 0x150000000}  # the damaged state is replaced
    assert json.loads(raw.metadata_store[adapter.STATE_KEY])["base"] == "0x150000000"
    assert adapter.image_source(raw).load_base == 0x150000000
    assert adapter.has_overrides(raw) and plugin._has_overrides(raw) is True  # so it can be cleared
    assert adapter.clear_overrides(raw) == 0
    assert adapter.MODULE_OVERRIDES_KEY not in raw.metadata_store and not adapter.has_overrides(raw)
    raw.store_metadata(adapter.MODULE_OVERRIDES_KEY, DEEP)
    raw.store_metadata(adapter.STATE_KEY, DEEP)
    plugin.clear_overrides_command(raw)
    assert not bn.log.find("error") and "removed" in bn.message_boxes[-1]["text"]
    assert adapter.MODULE_OVERRIDES_KEY not in raw.metadata_store
    plugin.clear_base_command(raw)  # Set/Clear Module Base and Clear Remembered Entry Point work again
    plugin.clear_oep_command(raw)
    assert not bn.log.find("error")


def test_per_view_metadata_is_versioned():
    from pe_rebuilder.core.overrides import parse_import_overrides

    view = bn.FakeBinaryView([(0x10000, b"MZ")])
    adapter.save_state(view, base=0x1000, oep_rva=0x20)
    assert json.loads(view.metadata_store[adapter.STATE_KEY]) == {
        "format": adapter.STATE_FORMAT, "version": adapter.METADATA_VERSION, "base": "0x1000", "oep_rva": "0x20",
    }
    assert adapter.METADATA_VERSION == 1 and adapter.STATE_FORMAT == "pe-rebuilder-state"
    view.metadata_store[adapter.STATE_KEY] = json.dumps({"base": "0x2000", "oep_rva": "0x10"})  # unversioned (older)
    assert adapter.load_state(view) == {"base": 0x2000, "oep_rva": 0x10}
    view.metadata_store[adapter.STATE_KEY] = json.dumps(
        {"format": adapter.STATE_FORMAT, "version": 2, "base": "0x3000", "later": [1, 2]}  # a newer version
    )
    assert adapter.load_state(view) == {"base": 0x3000}
    text = json.dumps({"format": "pe-rebuilder-import-overrides", "version": 2, "module": "other.dll",
                       "slots": {"0x1000": "drop"}})
    assert adapter.store_overrides(view, text, parse_import_overrides(text), "C:\\o\\other.json") == "other.dll"
    stored = json.loads(view.metadata_store[adapter.MODULE_OVERRIDES_KEY])
    assert stored["format"] == "pe-rebuilder-module-overrides" and stored["version"] == 1
    assert stored["modules"] == {"other": {"name": "other.dll", "path": "C:\\o\\other.json", "text": text}}
    for document in ({"modules": {"x": {"text": "{}"}}}, {"format": "pe-rebuilder-module-overrides", "version": 2,
                                                         "modules": {"x": {"text": "{}"}}}):
        adapter.store_text(view, adapter.MODULE_OVERRIDES_KEY, json.dumps(document))
        assert adapter._module_overrides(view) == {"x": {"name": "x", "path": "", "text": "{}"}}


def test_override_presence_is_checked_without_parsing(monkeypatch):
    from pe_rebuilder import plugin

    view = bn.FakeBinaryView([(0x10000, b"MZ")])
    assert plugin._has_overrides(view) is False
    view.store_metadata(adapter.MODULE_OVERRIDES_KEY, json.dumps({"modules": {}}))
    calls = []
    original = json.loads

    def spy(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter.json, "loads", spy)
    assert plugin._has_overrides(view) is True and calls == []  # a menu predicate parses nothing


# ----------------------------------------------------------- module map files


def test_module_map_dlls_must_be_regular_files(tmp_path, monkeypatch):
    (tmp_path / "folder.dll").mkdir()
    text = dump_module_map([ModuleSpec("folder.dll", 0x10000, path="folder.dll")])
    modules, notes = adapter.exports_from_module_map_text(text, str(tmp_path))
    assert modules == [] and "folder.dll" in notes[0] and "it is not a regular file" in notes[0]
    process = make_process()
    built = process.dlls["USER32.dll"][0]
    (tmp_path / "user32.dll").write_bytes(built.data)
    text = dump_module_map([ModuleSpec("USER32.dll", 0x10000000, path="user32.dll")])
    monkeypatch.setattr(adapter, "MAX_DLL_FILE_SIZE", 0x100)
    modules, notes = adapter.exports_from_module_map_text(text, str(tmp_path))
    assert modules == [] and "is larger than 256 bytes" in notes[0]


def test_a_module_map_dll_whose_sections_share_their_data_is_read_once(tmp_path, monkeypatch):
    """A crafted DLL named by a module map, with 1024 section headers mapping
    the same 1 MiB of file data, cost a copy of the file per section."""
    import tracemalloc

    from _pe_factory import SHARED_EXPORT_TARGET, shared_raw_data_pe

    (tmp_path / "shared.dll").write_bytes(shared_raw_data_pe(1 << 20, distinct_vas=True))
    text = dump_module_map([ModuleSpec("shared.dll", 0x10000000, path="shared.dll")])
    # The read buffer is sized by the cap; a small cap keeps it out of the measurement.
    monkeypatch.setattr(adapter, "MAX_DLL_FILE_SIZE", 2 << 20)
    tracemalloc.start()
    try:
        modules, notes = adapter.exports_from_module_map_text(text, str(tmp_path))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert notes == [] and [module.name for module in modules] == ["shared.dll"]
    assert modules[0].exports == {0x10000000 + SHARED_EXPORT_TARGET: "Probe"}
    assert peak < 8 << 20  # about 1 GiB before


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX")
def test_a_fifo_in_a_module_map_does_not_block(tmp_path):
    fifo = tmp_path / "pipe.dll"
    os.mkfifo(fifo)
    text = dump_module_map([ModuleSpec("pipe.dll", 0x10000, path=str(fifo))])
    modules, notes = adapter.exports_from_module_map_text(text, str(tmp_path))  # open() would block forever
    assert modules == [] and "not a regular file" in notes[0]


def test_reading_module_map_dlls_can_be_cancelled(tmp_path, monkeypatch):
    from pe_rebuilder.core.errors import Cancelled

    process = make_process()
    (tmp_path / "user32.dll").write_bytes(process.dlls["USER32.dll"][0].data)
    text = dump_module_map([ModuleSpec("USER32.dll", 0x10000000, path="user32.dll")])
    path = tmp_path / "map.json"
    path.write_text(text, encoding="utf-8")
    opened = []
    original = adapter._read_file

    def spy(file_path, limit):
        opened.append(file_path)
        return original(file_path, limit)

    monkeypatch.setattr(adapter, "_read_file", spy)
    with pytest.raises(Cancelled):
        adapter.exports_from_module_map_text(text, str(tmp_path), is_cancelled=lambda: True)
    assert opened == []
    with pytest.raises(Cancelled):
        adapter.exports_from_module_map(str(path), is_cancelled=lambda: True)
    assert opened == [str(path)]  # the map itself, but none of the DLLs it names
    modules, _ = adapter.exports_from_module_map_text(text, str(tmp_path), is_cancelled=lambda: False)
    assert [module.name for module in modules] == ["USER32.dll"]


def test_windows_paths_in_module_maps_are_absolute_on_every_host():
    for path in ("C:\\Windows\\System32\\kernel32.dll", "D:/dlls/k.dll", "\\\\server\\share\\k.dll", "//server/k.dll"):
        assert adapter._spec_path(ModuleSpec("k.dll", 0x1000, path=path), "/maps") == path
    relative = ModuleSpec("k.dll", 0x1000, path="dlls/k.dll")
    assert adapter._spec_path(relative, "/maps") == os.path.join("/maps", "dlls/k.dll")
    text = dump_module_map([ModuleSpec("k.dll", 0x1000, path="C:\\Windows\\System32\\no-such-file.dll")])
    _, missing, _ = adapter.module_map_report(text, os.path.join(os.sep, "maps", "m.json"))
    assert missing == ["C:\\Windows\\System32\\no-such-file.dll"]  # not joined to the map's directory


# ------------------------------------------------------------ API set search


def test_the_api_set_search_in_the_memory_map_is_bounded(monkeypatch):
    """A process can map many regions that start like a schema; at most
    MAX_SCHEMA_CANDIDATES of them are read and parsed."""
    starts = [0x7FF7_0000_0000 + 0x10000 * index for index in range(100)]
    header = struct.pack("<II", 6, 0x100) + bytes(0xF8)  # a version 6 header that lists no contract
    process, view = _live(
        extra_regions=[(start, header) for start in starts],
        memory_map=[debugger.DebugMemoryRegion(start, 0x100, execute=False) for start in starts],
    )
    calls = []
    original = adapter.parse_api_set_schema

    def spy(data):
        calls.append(len(data))
        return original(data)

    monkeypatch.setattr(adapter, "parse_api_set_schema", spy)
    controller = debugger.DebuggerController(view)
    assert adapter._schema_from_memory_map(controller, view, adapter.debugger_modules(controller)) is None
    assert len(calls) == adapter.MAX_SCHEMA_CANDIDATES == 8
