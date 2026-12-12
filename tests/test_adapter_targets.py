"""bn_adapter: the image an address belongs to, load bases of images mapped by
hand, the API set schema of the process, module map hints and overrides for
modules that are not the view's own."""

from __future__ import annotations

import json
import struct

import binaryninja as bn
import pytest
from binaryninja import debugger

from _images import Image
from _scenario import make_process
from test_core_apiset import CONTRACTS, schema
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder.core.constants import DIR_BASERELOC
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.overrides import dump_import_overrides
from pe_rebuilder.core.rebuild import RebuildOptions

MAIN_PATH = "C:\\samples\\packed.exe"
SCHEMA_AT = 0x7FF7_F000_2000


def _modules(process):
    modules = [debugger.DebugModule(MAIN_PATH, "packed.exe", process.main_base, process.main.size_of_image)]
    for dll, (built, base, _) in process.dlls.items():
        modules.append(debugger.DebugModule(f"Z:\\nonexistent\\System32\\{dll}", dll, base, built.size_of_image))
    return modules


def _live(process=None, *, extra_regions=(), **attach):
    process = process or make_process()
    view = bn.FakeBinaryView(process.regions() + list(extra_regions), file=bn.FakeFileMetadata("C:\\db\\p.bndb", MAIN_PATH))
    debugger.attach(view, modules=_modules(process), **attach)
    return process, view


# ------------------------------------------------------------- API set schema


def test_the_peb_is_found_with_the_dbgeng_pseudo_register():
    peb = 0x7FF7_F000_1000
    regions = [(peb, bytes(0x68) + struct.pack("<Q", SCHEMA_AT)), (SCHEMA_AT, schema(CONTRACTS))]
    process, view = _live(extra_regions=regions, backend={"? @$peb": "Evaluate expression: 140737219334144 = 00007ff7`f0001000"})
    source = adapter.image_source(view)
    table, description = adapter._api_sets(view, source, 8)
    assert table["api-ms-win-crt-runtime-l1-1"] == "ucrtbase.dll"
    assert description == "the debugged process (PEB ApiSetMap, the PEB found with the debugger's $peb, 4 contracts)"
    _, again = _live(extra_regions=regions, backend={"? @$peb": RuntimeError("busy"), "r $peb": "$peb=00007ff7f0001000"})
    assert adapter._api_sets(again, adapter.image_source(again), 8)[0] == table


def test_a_wow64_process_falls_back_to_the_other_peb_layout():
    teb, peb = 0x7FF7_F000_0000, 0x7FF7_F000_1000
    regions = [
        (teb, bytes(0x60) + struct.pack("<Q", peb)),  # only the native 64-bit TEB/PEB are readable
        (peb, bytes(0x68) + struct.pack("<Q", SCHEMA_AT)),
        (SCHEMA_AT, schema(CONTRACTS)),
    ]
    process, view = _live(extra_regions=regions, registers={"gsbase": teb})
    controller = debugger.DebuggerController(view)
    found = adapter._process_api_sets(controller, view, 4)  # a 32-bit module
    assert found is not None and found[1] == "PEB ApiSetMap"


def test_the_schema_is_found_in_the_memory_map():
    process = make_process()
    regions = [(SCHEMA_AT, schema(CONTRACTS))]
    memory_map = [
        debugger.DebugMemoryRegion(process.main_base, 0x1000, execute=False),  # inside a module: skipped
        debugger.DebugMemoryRegion(0x7FF7_E000_0000, 0x1000, execute=True),  # code: skipped
        debugger.DebugMemoryRegion(0x7FF7_E100_0000, 0x10),  # too small to hold a schema
        debugger.DebugMemoryRegion(0x7FF7_E200_0000, 0x1000),  # unreadable
        debugger.DebugMemoryRegion(SCHEMA_AT, 0x2000),
    ]
    process, view = _live(process, extra_regions=regions, memory_map=memory_map,
                          backend={"? @$peb": "Couldn't resolve error at '$peb'"})
    table, description = adapter._api_sets(view, adapter.image_source(view), 8)
    assert description == "the debugged process (found in its memory map, 4 contracts)"
    assert table["api-ms-win-core-synch-l1-2"] == "kernelbase.dll"


def test_schemas_that_are_not_api_sets_are_ignored(monkeypatch):
    other = schema([("not-an-api-set-1", [("", "x.dll")])])
    process, view = _live(extra_regions=[(SCHEMA_AT, other)], memory_map=[debugger.DebugMemoryRegion(SCHEMA_AT, 0x1000)])
    monkeypatch.setattr(adapter, "_local_api_sets", lambda: {"api-ms-win-x-l1-1": "kernelbase.dll"})
    table, description = adapter._api_sets(view, adapter.image_source(view), 8)
    assert description == "apisetschema.dll of this computer (the debugged process's schema was not found; 1 contracts)"
    assert adapter._schema_at(view, 0) is None and adapter._schema_at(view, SCHEMA_AT, 0x10) is None

    class NoMap:
        @property
        def memory_map(self):
            raise RuntimeError("no map")

    assert adapter._schema_from_memory_map(NoMap(), view, []) is None

    class OddRegions:
        memory_map = [object()]

    assert adapter._schema_from_memory_map(OddRegions(), view, []) is None
    assert adapter._peb_from_backend(object()) == []


def test_backend_output_is_parsed_strictly():
    _, view = _live(backend={"? @$peb": "Evaluate expression: 0 = 00000000`00000000", "r $peb": 7})
    controller = debugger.DebuggerController(view)
    assert adapter._peb_from_backend(controller) == []  # 0 is no PEB, and output must be text
    _, view = _live(backend={"? @$peb": "x = zz, y = 0x1234"})
    assert adapter._peb_from_backend(debugger.DebuggerController(view)) == [0x1234]


# ------------------------------------------------------ load bases offline


def _relocated_image(loaded_at: int) -> bytes:
    """An image whose headers say 0x140000000 but whose relocated pointers
    were relocated to ``loaded_at`` (a manual mapper)."""
    image = Image(base=0x140000000)
    data, rdata, text = image.rva[".data"], image.rva[".rdata"], image.rva[".text"]
    targets = [text, text + 0x10, rdata + 0x10, rdata + 0x200, data + 0x200, data + 0x300, data + 0x380, data + 0x3F8]
    entries = b""
    for index, rva in enumerate(targets):
        image.pointer(data + 8 * index, loaded_at + rva)
        entries += struct.pack("<H", (10 << 12) | (8 * index))
    block = struct.pack("<II", data, 8 + len(entries)) + entries
    image.write(rdata, block)
    image.directory(DIR_BASERELOC, rdata, len(block))
    return image.bytes()


def test_an_image_relocated_without_updating_its_headers_offline():
    loaded_at = 0x7FF6_5550_0000
    raw = bn.FakeBinaryView([(0x10000, _relocated_image(loaded_at))], view_type="Raw")
    source = adapter.address_source(raw, 0x10000)
    assert source.load_base == loaded_at and source.view_base == 0x10000
    assert source.notes[0].startswith(f"the image seems to be loaded at {loaded_at:#x}")
    assert "inferred from its relocated pointers (its headers say ImageBase 0x140000000)" == source.base_origin
    assert dict(adapter._inputs(raw, source, None, (), None, ()))["Load base"] == source.base_origin
    assert adapter.load_base_choices(raw, 0x10000) == [
        (loaded_at, "where its relocated pointers point"), (0x140000000, "the ImageBase in its headers"),
    ]
    given = adapter.address_source(raw, 0x10000, load_base=0x10000000)
    assert given.load_base == 0x10000000 and given.notes == () and given.base_origin == "given when the command was run"
    with pytest.raises(adapter.AdapterError, match="not an address"):
        adapter.address_source(raw, 0x10000, load_base=-5)
    result = adapter.rebuild_view(raw, source, options=RebuildOptions(rebuild_imports=False))
    assert result.image_base == loaded_at and result.inferred_base is None and not result.relocations_stripped
    wrong = adapter.rebuild_view(raw, given, options=RebuildOptions(rebuild_imports=False))
    assert wrong.inferred_base == loaded_at  # the core says the given base is wrong
    # A dump opened as a Raw view gets the same inference.
    dump = bn.FakeBinaryView([(0, _relocated_image(loaded_at))], view_type="Raw")
    assert adapter.image_source(dump).load_base == loaded_at
    adapter.save_state(dump, base=0x150000000)  # unless the base was set by hand
    assert adapter.image_source(dump).load_base == 0x150000000 and adapter.image_source(dump).notes == ()


def test_load_bases_of_images_that_tell_nothing():
    process = make_process()
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw")
    assert adapter.load_base_choices(raw, 0) == [(process.main_base, "the ImageBase in its headers")]
    source = adapter.address_source(raw, 0)
    assert source.load_base == process.main_base and source.notes == ()
    junk = bn.FakeBinaryView([(0x10000, b"MZ" + bytes(0x100))], view_type="Raw")
    assert adapter.load_base_choices(junk, 0x10000) == []
    assert adapter.address_source(junk, 0x10000).load_base == 0x10000
    huge = bytearray(process.image)
    header = adapter.parse_pe_header(process.image)
    struct.pack_into("<I", huge, header.optional_header_offset + 56, 0)  # SizeOfImage 0
    assert adapter._inferred_base(raw, 0, adapter.parse_pe_header(bytes(huge))) is None


# -------------------------------------------------- the image of an address


def test_the_image_an_address_lies_in():
    process = make_process()
    manual = 0x7FF7_0000_0000
    process, view = _live(process, extra_regions=[(manual, process.image)])
    own, rva = adapter.source_containing(view, process.main_base + 0x1010)
    assert own.kind == "view" and rva == 0x1010
    kernel_base = process.dlls["KERNEL32.dll"][1]
    other, rva = adapter.source_containing(view, kernel_base + 0x1000)
    assert other.kind == "module" and other.name == "KERNEL32.dll" and rva == 0x1000
    image, rva = adapter.source_containing(view, manual + 0x2010)  # found by its MZ header below
    assert image.kind == "address" and image.read_address == manual and rva == 0x2010
    with pytest.raises(adapter.AdapterError, match="is outside the module image"):
        adapter.source_containing(view, manual + 0x100000)  # past its SizeOfImage
    with pytest.raises(adapter.AdapterError, match="not an address"):
        adapter.source_containing(view, -1)


def test_the_memory_map_narrows_the_header_search():
    process = make_process()
    manual = 0x7FF7_0000_0000
    memory_map = [debugger.DebugMemoryRegion(manual, 0x1000), debugger.DebugMemoryRegion(manual + 0x1001, 0x10), object()]
    process, view = _live(process, extra_regions=[(manual, process.image)], memory_map=memory_map)
    assert adapter._header_candidates(debugger.DebuggerController(view), manual + 0x2010) == [manual]
    image, rva = adapter.source_containing(view, manual + 0x2010)
    assert image.read_address == manual and rva == 0x2010

    class NoMap:
        @property
        def memory_map(self):
            raise RuntimeError("no map")

    assert adapter._header_candidates(NoMap(), 0x3010) == [0x3000, 0x2000, 0x1000, 0]


def test_a_process_address_of_the_views_module_in_a_static_view():
    process = make_process()
    process, view = _live(process, extra_regions=[(0x140000000, process.main.data)])
    view._image_base = 0x140000000
    with pytest.raises(adapter.AdapterError, match="this view shows the module at 0x140000000"):
        adapter.source_containing(view, process.main_base + 0x1010)
    own, rva = adapter.source_containing(view, 0x140001010)
    assert own.kind == "view" and rva == 0x1010


def test_offline_addresses_outside_the_view_module():
    process = make_process()
    region = bytes(0x3000) + process.image  # a second image mapped by hand behind other data
    raw = bn.FakeBinaryView([(0, process.image), (0x100000, region)], view_type="Raw")
    found, rva = adapter.source_containing(raw, 0x103000 + 0x1010)
    assert found.kind == "address" and found.read_address == 0x103000 and rva == 0x1010
    with pytest.raises(adapter.AdapterError, match="not inside a module or a PE image"):
        adapter.source_containing(raw, 0x100010)
    nothing = bn.FakeBinaryView([(0x5000, b"\x00" * 0x100)], view_type="Raw")
    with pytest.raises(adapter.AdapterError, match="is not inside this view's module"):
        adapter.source_containing(nothing, 0x5010)


# ---------------------------------------------- module maps keep the hints


def test_an_offline_rebuild_from_an_embedded_map_writes_the_real_hints():
    process, view = _live()
    text = adapter.module_map_from_debugger(view)
    live = adapter.rebuild_view(view, adapter.image_source(view), options=RebuildOptions())
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw")
    adapter.store_text(raw, adapter.MODULE_MAP_KEY, text)
    adapter.save_state(raw, base=process.main_base)
    offline = adapter.rebuild_view(raw, adapter.image_source(raw), options=RebuildOptions())
    hints = {(entry.module, entry.name): entry.hint for entry in offline.imports}
    assert hints == {(entry.module, entry.name): entry.hint for entry in live.imports}
    assert hints[("KERNEL32.dll", "CreateFileW")] == 1 and hints[("KERNEL32.dll", "HeapAlloc")] == 3
    assert hints[("USER32.dll", "MessageBoxW")] == 1
    modules, _ = adapter.exports_from_module_map_text(text, "C:\\")
    kernel = next(module for module in modules if module.name == "KERNEL32.dll")
    create = process.addresses[("KERNEL32.dll", "CreateFileW")]
    assert kernel.symbols["CreateFileW"] == create
    assert any(label.startswith("#") and address == create for label, address in kernel.symbols.items())


def test_saved_maps_cap_the_names_of_one_address(monkeypatch):
    process, view = _live()
    monkeypatch.setattr(adapter, "MAX_ALIASES", 1)
    notes: list[str] = []
    text = adapter.module_map_from_debugger(view, notes=notes)
    assert any("export names; only the first 1 were saved" in note for note in notes)
    assert all(not isinstance(value, list) for item in json.loads(text)["modules"] for value in item.get("exports", {}).values())


# ------------------------------------------------ overrides of other modules


def test_overrides_are_kept_per_module():
    process, view = _live()
    own_text = dump_import_overrides([IATEntry(0x3000, "KERNEL32.dll", "CreateFileW")])
    dll_text = dump_import_overrides([IATEntry(0x2000, "KERNEL32.dll", "CloseHandle")], module="USER32.dll")
    named_own = dump_import_overrides([IATEntry(0x3008, "KERNEL32.dll", "HeapAlloc")], module="PACKED.EXE")
    assert not adapter.has_overrides(view)
    from pe_rebuilder.core.overrides import parse_import_overrides

    assert adapter.store_overrides(view, dll_text, parse_import_overrides(dll_text), "C:\\o\\user32.json") == "USER32.dll"
    assert adapter.has_overrides(view) and adapter.overridden_modules(view) == ["USER32.dll"]
    own = adapter.image_source(view)
    assert adapter.overrides_for(view, own) == (None, "")
    user32 = next(m for m in adapter.debugger_modules(debugger.DebuggerController(view)) if m.name == "USER32.dll")
    module = adapter.module_source(view, user32)
    overrides, path = adapter.overrides_for(view, module)
    assert overrides.imports == {0x2000: ("KERNEL32.dll", "CloseHandle")} and path == "C:\\o\\user32.json"
    analysis, _ = adapter.scan_view(view, module, options=RebuildOptions())
    assert analysis.overrides_applied == 1 and dict(analysis.inputs)["Import overrides"].startswith("C:\\o\\user32.json")
    assert adapter.store_overrides(view, own_text, parse_import_overrides(own_text), "C:\\o\\own.json") == "this view's module"
    assert adapter.store_overrides(view, named_own, parse_import_overrides(named_own), "C:\\o\\n.json") == "this view's module"
    assert adapter.overrides_for(view, own)[0].imports == {0x3008: ("KERNEL32.dll", "HeapAlloc")}
    assert adapter.clear_overrides(view) == 2
    assert not adapter.has_overrides(view) and adapter.overrides_for(view, module) == (None, "")


def test_damaged_module_override_metadata_is_ignored():
    _, view = _live()
    for damaged in ("{", "[]", json.dumps({"modules": []}), json.dumps({"modules": {"a": 5, 3: {}, "b": {"text": 1}}})):
        adapter.store_text(view, adapter.MODULE_OVERRIDES_KEY, damaged)
        assert adapter._module_overrides(view) == {}
    adapter.store_text(view, adapter.MODULE_OVERRIDES_KEY, json.dumps({"modules": {"x": {"text": "{}"}}}))
    assert adapter._module_overrides(view) == {"x": {"name": "x", "path": "", "text": "{}"}}


def test_the_last_scan_remembers_its_module():
    process, view = _live()
    analysis, _ = adapter.scan_view(view, adapter.image_source(view), options=RebuildOptions())
    assert adapter.last_scan_module(view) == ""
    adapter.remember_scan(view, analysis, "merge", "USER32.dll")
    assert adapter.last_scan_module(view) == "USER32.dll" and adapter.last_scan(view) == (analysis, "merge")
