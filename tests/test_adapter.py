"""bn_adapter against the fake Binary Ninja API (and the fake debugger)."""

from __future__ import annotations

import json
import os
import sys
import threading

import binaryninja as bn
import pytest
from binaryninja import debugger

from _scenario import make_process
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder.core.errors import Cancelled, ParseError
from pe_rebuilder.core.import_builder import parse_imports
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.module_map import FORMAT, ModuleSpec, dump_module_map
from pe_rebuilder.core.pe_parser import parse_pe_header
from pe_rebuilder.core.rebuild import RebuildOptions

MAIN_PATH = "C:\\samples\\packed.exe"


def _debug_modules(process):
    modules = [
        debugger.DebugModule(MAIN_PATH, "packed.exe", process.main_base, process.main.size_of_image)
    ]
    for dll, (built, base, _) in process.dlls.items():
        modules.append(debugger.DebugModule(f"Z:\\nonexistent\\System32\\{dll}", dll, base, built.size_of_image))
    return modules


def _live(process=None, *, attach=True):
    process = process or make_process()
    view = bn.FakeBinaryView(process.regions(), file=bn.FakeFileMetadata("C:\\db\\packed.exe.bndb", MAIN_PATH))
    if attach:
        debugger.attach(view, modules=_debug_modules(process))
    return process, view


def _raw(process=None):
    process = process or make_process()
    view = bn.FakeBinaryView([(0, process.image)], view_type="Raw", file=bn.FakeFileMetadata("C:\\dumps\\dump.bin"))
    return process, view


def _write_module_map(tmp_path, process) -> str:
    specs = []
    for dll, (built, base, _) in process.dlls.items():
        path = tmp_path / dll
        path.write_bytes(built.data)
        specs.append(ModuleSpec(dll, base, path=dll))  # relative to the map
    map_path = tmp_path / "modules.json"
    map_path.write_text(dump_module_map(specs), encoding="utf-8")
    return str(map_path)


# --------------------------------------------------------------------- logging


def test_logger_is_cached_per_session(monkeypatch):
    _, view = _live(attach=False)
    first = adapter.get_logger(view)
    assert adapter.get_logger(view) is first
    assert (view.file.session_id, adapter.LOGGER_NAME) in bn.log.Logger.created
    first.log_info("hello")
    assert bn.log.messages[-1] == ("info", adapter.LOGGER_NAME, "hello")
    assert adapter.get_logger(object()) is adapter.get_logger(None)


def test_logger_fallback(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("no logger")

    monkeypatch.setattr(bn.log, "Logger", broken)
    monkeypatch.setattr(adapter, "_LOGGERS", {})
    logger = adapter.get_logger(None)
    for level in ("debug", "info", "warn", "error"):
        getattr(logger, f"log_{level}")(f"{level} text")
        assert bn.log.messages[-1] == (level, "", f"[{adapter.LOGGER_NAME}] {level} text")


def test_session_lock():
    _, first = _live(attach=False)
    _, second = _live(attach=False)
    assert adapter.session_lock(first) is adapter.session_lock(first)
    assert adapter.session_lock(first) is not adapter.session_lock(second)
    assert isinstance(adapter.session_lock(object()), type(threading.Lock()))


# ----------------------------------------------------------------------- state


def test_state_round_trip_and_damage():
    _, view = _live(attach=False)
    assert adapter.load_state(view) == {}
    assert adapter.save_state(view, base=0x7FF600000000, module_map="C:\\m.json") == {
        "base": 0x7FF600000000,
        "module_map": "C:\\m.json",
    }
    assert json.loads(view.metadata_store[adapter.STATE_KEY]) == {
        "format": "pe-rebuilder-state", "version": 1, "base": "0x7ff600000000", "module_map": "C:\\m.json",
    }
    adapter.save_state(view, oep=0x1234, module_map=None)
    assert adapter.load_state(view) == {"base": 0x7FF600000000, "oep": 0x1234}
    for damaged in (5, "not json", json.dumps([1]), json.dumps({"base": "zz", "oep": "0x" + "f" * 17, "module_map": 3})):
        view.metadata_store[adapter.STATE_KEY] = damaged
        assert adapter.load_state(view) == {}
    assert adapter.load_state(object()) == {}


# ---------------------------------------------------------------------- memory


def test_read_memory_fills_holes():
    view = bn.FakeBinaryView([(0x10000, b"A" * 0x1800), (0x12000, b"B" * 0x100)])
    data, missing = adapter.read_memory(view, 0x10000, 0x2200)
    assert data[:0x1800] == b"A" * 0x1800
    assert data[0x1800:0x2000] == bytes(0x800)
    assert data[0x2000:0x2100] == b"B" * 0x100
    assert data[0x2100:] == bytes(0x100)
    assert missing == 0x800 + 0x100
    assert adapter.read_memory(view, 0x10000, 0) == (b"", 0)
    with pytest.raises(adapter.AdapterError):
        adapter.read_memory(view, 0, -1)
    with pytest.raises(adapter.AdapterError):
        adapter.read_memory(view, 0, adapter.MAX_IMAGE_SIZE + 1)
    with pytest.raises(Cancelled):
        adapter.read_memory(view, 0x10000, 0x100, is_cancelled=lambda: True)


def test_read_memory_survives_broken_views():
    raising = bn.FakeBinaryView([(0, b"x" * 0x10)], read_error=RuntimeError("gone"))
    assert adapter.read_memory(raising, 0, 0x10) == (bytes(0x10), 0x10)

    class Weird:
        def read(self, address, size):
            return "text"

    assert adapter.read_memory(Weird(), 0, 4) == (bytes(4), 4)
    assert adapter.read_memory(Weird(), (1 << 64) - 2, 4) == (bytes(4), 4)


# -------------------------------------------------------------------- debugger


def test_debugger_controller():
    process, view = _live()
    controller = adapter.debugger_controller(view)
    assert controller is not None and controller.connected
    _, offline = _live(attach=False)
    assert adapter.debugger_controller(offline) is None


def test_debugger_controller_unavailable(monkeypatch):
    _, view = _live()
    monkeypatch.setitem(sys.modules, "binaryninja.debugger", None)
    assert adapter.debugger_controller(view) is None


def test_debugger_controller_raising(monkeypatch):
    _, view = _live()

    def broken(bv):
        raise RuntimeError("no debugger core")

    monkeypatch.setattr(debugger, "DebuggerController", broken)
    assert adapter.debugger_controller(view) is None


def test_debugger_modules():
    class Controller:
        @property
        def modules(self):
            class Bad:
                address = "nope"

            return [
                debugger.DebugModule("C:\\x\\b.dll", "", 0x3000, 0x1000),
                debugger.DebugModule("C:\\x\\a.dll", "a.dll", 0x2000, 0),
                debugger.DebugModule("", "", 0x4000, 0),
                debugger.DebugModule("C:\\x\\zero.dll", "zero.dll", 0, 0),
                Bad(),
            ]

    modules = adapter.debugger_modules(Controller())
    assert [(m.name, m.base, m.size, m.path) for m in modules] == [
        ("a.dll", 0x2000, 0, "C:\\x\\a.dll"),
        ("b.dll", 0x3000, 0x1000, "C:\\x\\b.dll"),
    ]

    class Broken:
        @property
        def modules(self):
            raise RuntimeError("detached")

    assert adapter.debugger_modules(Broken()) == []


# ---------------------------------------------------------------- image source


def test_image_source_with_debugger():
    process, view = _live()
    source = adapter.image_source(view)
    assert source.live and source.view is view
    assert source.read_address == source.load_base == process.main_base
    assert source.size_hint == process.main.size_of_image
    assert {module.name for module in source.modules} == {"packed.exe", "ntdll.dll", "KERNEL32.dll", "USER32.dll"}
    assert adapter.image_source(view, base=0x1230000).load_base == 0x1230000


def test_image_source_falls_back_to_the_module_at_the_view_start():
    process, view = _live(attach=False)
    view.file.original_filename = "C:\\other\\renamed.exe"
    view.file.filename = ""
    debugger.attach(view, modules=_debug_modules(process))
    view._image_base = process.main_base
    assert adapter.image_source(view).load_base == process.main_base
    view._image_base = 0x1000
    with pytest.raises(adapter.AdapterError, match="no module matching"):
        adapter.image_source(view)


def test_image_source_offline():
    process, raw = _raw()
    source = adapter.image_source(raw)
    assert not source.live and source.read_address == 0
    assert source.load_base == process.main_base  # ImageBase in the dumped header
    adapter.save_state(raw, base=0x7FF600000000)
    assert adapter.image_source(raw).load_base == 0x7FF600000000
    garbage = bn.FakeBinaryView([(0x1000, b"nothing here")], view_type="Raw")
    assert adapter.image_source(garbage).load_base == 0x1000
    _, pe_view = _live(attach=False)
    assert adapter.image_source(pe_view).read_address == min(start for start, _ in process.regions())


def test_read_header_falls_back_to_the_file_on_disk():
    process = make_process()
    damaged = bytearray(process.image)
    damaged[:0x200] = bytes(0x200)
    parent = bn.FakeBinaryView([(0, process.main.data)], view_type="Raw")
    view = bn.FakeBinaryView([(process.main_base, bytes(damaged))], parent=parent)
    source = adapter.ImageSource(view, process.main_base, process.main_base)
    header, notes = adapter.read_header(view, source)
    assert header.image_base == process.main.image_base and "file on disk" in notes[0]
    alone = bn.FakeBinaryView([(process.main_base, bytes(damaged))])
    with pytest.raises(adapter.AdapterError, match="not a PE header"):
        adapter.read_header(alone, adapter.ImageSource(alone, process.main_base, process.main_base))
    useless_parent = bn.FakeBinaryView([(0, b"MZ" + bytes(10))], view_type="Raw")
    orphan = bn.FakeBinaryView([(process.main_base, bytes(damaged))], parent=useless_parent)
    with pytest.raises(adapter.AdapterError):
        adapter.read_header(orphan, adapter.ImageSource(orphan, process.main_base, process.main_base))


def test_dump_image():
    process, view = _live()
    source = adapter.image_source(view)
    header, _ = adapter.read_header(view, source)
    image, notes = adapter.dump_image(source, header)
    assert image == process.image and notes == []
    bigger = adapter.ImageSource(view, process.main_base, process.main_base, size_hint=len(process.image) + 0x1000)
    image, notes = adapter.dump_image(bigger, header)
    assert len(image) == len(process.image) + 0x1000 and "could not be read" in notes[0]
    from dataclasses import replace

    with pytest.raises(adapter.AdapterError, match="limit"):
        adapter.dump_image(source, replace(header, size_of_image=adapter.MAX_IMAGE_SIZE + 0x1000))
    unsized = adapter.ImageSource(view, process.main_base, process.main_base)
    with pytest.raises(adapter.AdapterError, match="size is 0"):
        adapter.dump_image(unsized, replace(header, size_of_image=0, sections=[]))


# --------------------------------------------------------------------- exports


def test_exports_from_process():
    process, view = _live()
    source = adapter.image_source(view)
    modules, notes = adapter.exports_from_process(view, source.modules, exclude_base=process.main_base)
    assert notes == []
    by_name = {module.name: module for module in modules}
    assert set(by_name) == {"ntdll.dll", "KERNEL32.dll", "USER32.dll"}
    assert by_name["KERNEL32.dll"].forwarders["HeapAlloc"] == "NTDLL.RtlAllocateHeap"
    broken = [adapter.LoadedModule("ghost.dll", 0x5000000, 0x1000)]
    modules, notes = adapter.exports_from_process(view, broken)
    assert modules == [] and "ghost.dll" in notes[0]
    with pytest.raises(Cancelled):
        adapter.exports_from_process(view, source.modules, is_cancelled=lambda: True)


def test_exports_from_module_map(tmp_path):
    process = make_process()
    path = _write_module_map(tmp_path, process)
    modules, notes = adapter.exports_from_module_map(path)
    assert notes == [] and {module.name for module in modules} == set(process.dlls)
    inline = tmp_path / "inline.json"
    inline.write_text(
        json.dumps(
            {
                "format": FORMAT,
                "version": 1,
                "modules": [
                    {"name": "x.dll", "base": "0x10000", "exports": {"0x10010": "F"}},
                    {"name": "missing.dll", "base": "0x20000", "path": str(tmp_path / "missing.dll")},
                    {"name": "junk.dll", "base": "0x30000", "path": str(inline)},
                ],
            }
        ),
        encoding="utf-8",
    )
    modules, notes = adapter.exports_from_module_map(str(inline))
    assert [(module.name, module.exports) for module in modules] == [("x.dll", {0x10010: "F"})]
    assert modules[0].symbols == {"F": 0x10010}
    assert len(notes) == 2 and "missing.dll" in notes[0] and "junk.dll" in notes[1]
    with pytest.raises(adapter.AdapterError, match="cannot be read"):
        adapter.exports_from_module_map(str(tmp_path / "nope.json"))
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.exports_from_module_map(str(bad))


def test_oversized_files_are_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DLL_FILE_SIZE", 0x100)
    process = make_process()
    path = _write_module_map(tmp_path, process)
    modules, notes = adapter.exports_from_module_map(path)
    assert modules == [] and all("larger than" in note for note in notes)


def test_module_map_from_debugger():
    process, view = _live()
    text = adapter.module_map_from_debugger(view)
    names = [module["name"] for module in json.loads(text)["modules"]]
    assert names == ["packed.exe", "USER32.dll", "KERNEL32.dll", "ntdll.dll"]  # sorted by base address
    assert MAIN_PATH in text.replace("\\\\", "\\")
    _, offline = _live(attach=False)
    with pytest.raises(adapter.AdapterError, match="not connected"):
        adapter.module_map_from_debugger(offline)
    nameless = bn.FakeBinaryView([(0, b"")])
    debugger.attach(nameless, modules=[debugger.DebugModule("", "x.dll", 0x10000, 0)])
    with pytest.raises(adapter.AdapterError, match="no modules with a path"):
        adapter.module_map_from_debugger(nameless)


def test_collect_exports(tmp_path):
    process, view = _live()
    live = adapter.collect_exports(view, adapter.image_source(view))
    assert set(live.modules) == set(process.dlls) and live.warnings == []
    heap = process.addresses[("KERNEL32.dll", "HeapAlloc")]
    assert live.exports["KERNEL32.dll"][heap] == "HeapAlloc"
    unresolved = adapter.collect_exports(view, adapter.image_source(view), resolve_forwarders=False)
    assert heap not in unresolved.exports["KERNEL32.dll"]
    _, raw = _raw(process)
    nothing = adapter.collect_exports(raw, adapter.image_source(raw))
    assert nothing.exports == {} and "module map" in nothing.warnings[0]
    adapter.save_state(raw, module_map=_write_module_map(tmp_path, process))
    offline = adapter.collect_exports(raw, adapter.image_source(raw))
    assert offline.exports == live.exports


def test_collect_exports_reports_malformed_export_entries(monkeypatch):
    from dataclasses import replace

    process, view = _live()
    read = adapter.exports_from_process

    def damaged(*args, **kwargs):
        modules, notes = read(*args, **kwargs)
        return [replace(module, skipped=2, name_unreadable=True) if module.name == "USER32.dll" else module
                for module in modules], notes

    monkeypatch.setattr(adapter, "exports_from_process", damaged)
    collection = adapter.collect_exports(view, adapter.image_source(view))
    assert collection.warnings == [
        "at least 2 malformed export entries of USER32.dll were ignored; IAT slots that hold them may be named by "
        "ordinal or not matched",
        "the DLL name in the export directory of USER32.dll could not be read",
    ]


# ------------------------------------------------------------------ operations


def test_scan_view_live_and_offline(tmp_path):
    process, view = _live()
    steps = []
    result, notes = adapter.scan_view(view, adapter.image_source(view), options=RebuildOptions(), progress=steps.append)
    assert {entry.rva: (entry.module, entry.name) for entry in result.entries} == process.expected
    assert notes == [] and steps == ["reading the image", "reading exports", "scanning for IAT slots"]
    _, raw = _raw(process)
    adapter.save_state(raw, base=process.main_base, module_map=_write_module_map(tmp_path, process))
    offline, _ = adapter.scan_view(raw, adapter.image_source(raw), options=RebuildOptions())
    assert offline.entries == result.entries
    _, empty = _raw(process)
    with pytest.raises(adapter.AdapterError, match="^No export information: connect the debugger"):
        adapter.scan_view(empty, adapter.image_source(empty), options=RebuildOptions())


def test_rebuild_view():
    process, view = _live()
    steps = []
    result = adapter.rebuild_view(view, adapter.image_source(view), options=RebuildOptions(), progress=steps.append)
    found = {entry.rva: (entry.module, entry.name) for entry in parse_imports(result.data, result.header)}
    assert found == process.expected
    assert steps == ["reading the image", "reading exports", "rebuilding"]
    assert result.image_base == process.main_base
    dump_only = adapter.rebuild_view(
        view, adapter.image_source(view), options=RebuildOptions(rebuild_imports=False), oep=0x1010
    )
    assert dump_only.import_table is None and dump_only.entry_point == 0x1010


def test_rebuild_view_carries_adapter_notes():
    process = make_process()
    damaged = bytearray(process.image)
    damaged[:0x200] = bytes(0x200)
    parent = bn.FakeBinaryView([(0, process.main.data)], view_type="Raw")
    view = bn.FakeBinaryView(
        [(process.main_base, bytes(damaged))] + [(base, image) for _, base, image in process.dlls.values()],
        parent=parent,
        file=bn.FakeFileMetadata("x.bndb", MAIN_PATH),
    )
    debugger.attach(view, modules=_debug_modules(process))
    result = adapter.rebuild_view(view, adapter.image_source(view), options=RebuildOptions())
    assert "file on disk" in result.warnings[0]
    assert {entry.rva for entry in result.imports} == set(process.expected)


def test_annotate_iat_is_one_undo_step():
    process, view = _live()
    source = adapter.image_source(view)
    entries = [IATEntry(0x3000, "KERNEL32.dll", "CreateFileW"), IATEntry(0x3008, "KERNEL32.dll", "#12")]
    assert adapter.annotate_iat(view, source, entries) == 2
    first = view.get_symbol_at(process.main_base + 0x3000)
    assert first.type == bn.SymbolType.ImportAddressSymbol
    assert first.short_name == "CreateFileW" and first.full_name == "KERNEL32.dll!CreateFileW"
    assert view.get_symbol_at(process.main_base + 0x3008).short_name == "kernel32_Ordinal_12"
    assert view.get_comment_at(process.main_base + 0x3000) == "IAT: KERNEL32.dll!CreateFileW"
    assert view.undo() is True
    assert view.symbols == {} and view.comments == {}


def test_annotate_iat_without_transactions():
    class Plain:
        def __init__(self):
            self.symbols, self.comments, self.calls = {}, {}, []

        def define_user_symbol(self, symbol):
            self.symbols[symbol.address] = symbol

        def set_comment_at(self, address, text):
            self.comments[address] = text

    class Journaled(Plain):
        def begin_undo_actions(self):
            self.calls.append("begin")
            return "state"

        def commit_undo_actions(self, state):
            self.calls.append(("commit", state))

        def revert_undo_actions(self, state):
            self.calls.append(("revert", state))

    source = adapter.ImageSource(None, 0x400000, 0x400000)
    plain = Plain()
    assert adapter.annotate_iat(plain, source, [IATEntry(0x10, "k.dll", "f")]) == 1
    assert plain.comments == {0x400010: "IAT: k.dll!f"}
    journaled = Journaled()
    adapter.annotate_iat(journaled, source, [IATEntry(0x10, "k.dll", "f")])
    assert journaled.calls == ["begin", ("commit", "state")]
    failing = Journaled()
    failing.set_comment_at = None  # type: ignore[assignment]
    with pytest.raises(TypeError):
        adapter.annotate_iat(failing, source, [IATEntry(0x10, "k.dll", "f")])
    assert failing.calls == ["begin", ("revert", "state")]


def test_default_output_name():
    process, view = _live(attach=False)
    header = parse_pe_header(process.main.data)
    assert adapter.default_output_name(view, header) == "packed_rebuilt.exe"
    dll_header = parse_pe_header(process.dlls["USER32.dll"][0].data)
    assert adapter.default_output_name(view, dll_header) == "packed_rebuilt.dll"
    bndb = bn.FakeBinaryView([(0, b"")], file=bn.FakeFileMetadata("C:\\db\\sample.bndb", ""))
    assert adapter.default_output_name(bndb) == "sample_rebuilt.exe"
    assert adapter.default_output_name(object()) == "module_rebuilt.exe"


def test_write_output(tmp_path, monkeypatch):
    target = tmp_path / "out.exe"
    adapter.write_output(str(target), b"MZdata")
    assert target.read_bytes() == b"MZdata"
    adapter.write_output(str(target), b"again")
    assert target.read_bytes() == b"again"
    with pytest.raises(adapter.AdapterError, match="directory"):
        adapter.write_output(str(tmp_path), b"x")
    with pytest.raises(adapter.AdapterError, match="no output file"):
        adapter.write_output("", b"x")

    def failing_replace(source, destination):
        raise OSError("disk full")

    monkeypatch.setattr(adapter.os, "replace", failing_replace)
    with pytest.raises(OSError, match="disk full"):
        adapter.write_output(str(tmp_path / "other.exe"), b"x")
    assert sorted(os.listdir(tmp_path)) == ["out.exe"]  # no temporary file left behind


def test_iat_entries_are_annotated_at_view_addresses_for_raw_dumps():
    process, raw = _raw()
    source = adapter.image_source(raw)
    adapter.annotate_iat(raw, source, [IATEntry(0x3000, "k.dll", "f")])
    assert raw.get_symbol_at(0x3000) is not None
    assert raw.get_symbol_at(process.main_base + 0x3000) is None
