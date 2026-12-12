"""Plugin commands end to end against the fake API."""

from __future__ import annotations

import json
import os

import binaryninja as bn
import pytest
from binaryninja import debugger

from _scenario import make_process
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder import plugin
from pe_rebuilder.core.constants import DLLCHAR_DYNAMIC_BASE
from pe_rebuilder.core.errors import Cancelled
from pe_rebuilder.core.import_builder import parse_imports
from pe_rebuilder.core.module_map import ModuleSpec, dump_module_map
from pe_rebuilder.core.pe_parser import parse_pe_header
from pe_rebuilder.core.report import escape_markdown
from pe_rebuilder.core.writer import DEFAULT_IMPORT_SECTION_NAME

MAIN_PATH = "C:\\samples\\packed.exe"


@pytest.fixture
def live():
    process = make_process()
    view = bn.FakeBinaryView(process.regions(), file=bn.FakeFileMetadata("C:\\db\\packed.bndb", MAIN_PATH))
    modules = [debugger.DebugModule(MAIN_PATH, "packed.exe", process.main_base, process.main.size_of_image)]
    for dll, (built, base, _) in process.dlls.items():
        modules.append(debugger.DebugModule(f"Z:\\nonexistent\\System32\\{dll}", dll, base, built.size_of_image))
    debugger.attach(view, modules=modules)
    plugin._register_settings()
    return process, view


def _imports(path: str) -> dict[int, tuple[str, str]]:
    with open(path, "rb") as handle:
        data = handle.read()
    return {entry.rva: (entry.module, entry.name) for entry in parse_imports(data)}


def test_rebuild_command(live, tmp_path):
    process, view = live
    output = tmp_path / "packed_rebuilt.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(view)
    assert _imports(str(output)) == process.expected
    call = [args for name, args in bn.interaction_calls if name == "get_save_filename_input"][0]
    assert call[2] == "packed_rebuilt.exe"
    report = bn.reports[-1]
    assert report["kind"] == "markdown" and "Imports rebuilt: 5 functions" in report["contents"]
    assert f"Written to {escape_markdown(str(output))}" in report["contents"]
    task = bn.BackgroundTaskThread.started[-1]
    assert task.progress_history[1:] == [
        "PE Rebuilder: reading the image",
        "PE Rebuilder: reading exports",
        "PE Rebuilder: rebuilding",
    ]
    assert bn.log.find("info", "Wrote packed_rebuilt.exe")
    assert not adapter.session_lock(view).locked()


def test_rebuild_with_entry_point_here(live, tmp_path):
    process, view = live
    output = tmp_path / "oep.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_with_oep_here(view, process.main_base + 0x1010)
    with open(output, "rb") as handle:
        assert parse_pe_header(handle.read()).entry_point == 0x1010
    assert adapter.load_state(view)["oep_rva"] == 0x1010  # an RVA: it survives a different load address
    # The next plain rebuild remembers the entry point.
    again = tmp_path / "again.exe"
    bn.queue_answers("get_save_filename_input", str(again))
    plugin.rebuild_command(view)
    with open(again, "rb") as handle:
        assert parse_pe_header(handle.read()).entry_point == 0x1010
    plugin.rebuild_with_oep_here(view, 0x10)
    assert "outside the module image" in bn.log.find("error")[-1]


def test_stored_entry_point_outside_the_image_is_ignored(live, tmp_path):
    process, view = live
    adapter.save_state(view, oep=0x10)
    output = tmp_path / "x.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(view)
    with open(output, "rb") as handle:
        assert parse_pe_header(handle.read()).entry_point == process.main.entry_rva


def test_dump_command_keeps_the_import_directory(live, tmp_path):
    process, view = live
    output = tmp_path / "dump.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.dump_command(view)
    assert _imports(str(output)) == {}  # the dump's import directory was wiped by the "packer"
    assert "The import directory was not rebuilt." in bn.reports[-1]["contents"]
    assert bn.log.find("info", "imports unchanged")


def test_cancelled_save_dialog_does_nothing(live):
    _, view = live
    plugin.rebuild_command(view)
    assert bn.BackgroundTaskThread.started == [] and bn.reports == [] and not bn.log.find("error")


def test_scan_command(live):
    process, view = live
    plugin.scan_command(view)
    report = bn.reports[-1]
    assert report["title"] == f"PE Rebuilder: IAT of the module at {process.main_base:#x}"
    assert "5 IAT slots in 1 run from 2 modules." in report["contents"]
    bn.set_ui_enabled(False)
    plugin.scan_command(view)
    assert len(bn.reports) == 1
    assert bn.log.find("info", "5 IAT slots in 1 run")


def test_annotate_command(live):
    process, view = live
    plugin.annotate_command(view)
    for rva, (module, name) in process.expected.items():
        symbol = view.get_symbol_at(process.main_base + rva)
        assert symbol is not None and symbol.short_name == name
    assert bn.message_boxes[-1]["text"] == "Named 5 IAT slots."


def test_notes_are_logged_as_warnings(live, tmp_path):
    process, view = live
    modules = list(debugger.DebuggerController(view).modules) + [debugger.DebugModule("C:\\ghost.dll", "ghost.dll", 0x10000, 0x1000)]
    debugger.attach(view, modules=modules)
    plugin.scan_command(view)
    assert bn.log.find("warn", "the exports of ghost.dll could not be read")
    bn.log.reset()
    plugin.annotate_command(view)
    assert bn.log.find("warn", "ghost.dll")
    bn.log.reset()
    bn.queue_answers("get_save_filename_input", str(tmp_path / "noted.exe"))
    plugin.rebuild_command(view)
    assert bn.log.find("warn", "ghost.dll")
    assert _imports(str(tmp_path / "noted.exe")) == process.expected


def test_offline_workflow(tmp_path):
    """A Raw dump, a module map and a base address set by hand."""
    process = make_process()
    raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw", file=bn.FakeFileMetadata("C:\\dumps\\dump.bin"))
    plugin._register_settings()
    specs = []
    for dll, (built, base, _) in process.dlls.items():
        (tmp_path / dll).write_bytes(built.data)
        specs.append(ModuleSpec(dll, base, path=str(tmp_path / dll)))
    map_path = tmp_path / "modules.json"
    map_path.write_text(dump_module_map(specs), encoding="utf-8")
    assert plugin._has_module_map(raw) is False
    bn.queue_answers("get_open_filename_input", str(map_path))
    plugin.load_map_command(raw)
    assert plugin._has_module_map(raw) is True
    assert "3 module(s)" in bn.message_boxes[-1]["text"]
    bn.queue_answers("get_address_input", process.main_base)
    plugin.set_base_command(raw)
    assert adapter.load_state(raw)["base"] == process.main_base
    output = tmp_path / "offline.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(raw)
    assert _imports(str(output)) == process.expected
    plugin.clear_map_command(raw)
    assert plugin._has_module_map(raw) is False


def test_load_map_errors(live, tmp_path):
    _, view = live
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(bad))
    plugin.load_map_command(view)
    assert "Load Module Map: the format field" in bn.log.find("error")[-1]
    assert "module_map" not in adapter.load_state(view)
    plugin.load_map_command(view)  # cancelled dialog
    bn.queue_answers("get_open_filename_input", str(tmp_path / "missing.json"))
    plugin.load_map_command(view)
    assert "Load Module Map:" in bn.log.find("error")[-1]


def test_set_base_errors(live):
    _, view = live
    plugin.set_base_command(view)  # cancelled
    assert "base" not in adapter.load_state(view)
    bn.queue_answers("get_address_input", -5)
    plugin.set_base_command(view)
    assert "is not an address" in bn.log.find("error")[-1]


def test_save_map_command(live, tmp_path):
    process, view = live
    output = tmp_path / "map.json"
    bn.queue_answers("get_save_filename_input", str(output).encode())  # bytes are accepted too
    plugin.save_map_command(view)
    document = json.loads(output.read_text(encoding="utf-8"))
    assert len(document["modules"]) == 4
    assert "Saved 4 module(s)" in bn.message_boxes[-1]["text"]


def test_busy_session(live):
    _, view = live
    lock = adapter.session_lock(view)
    lock.acquire()
    try:
        plugin.scan_command(view)
    finally:
        lock.release()
    assert "still running" in bn.message_boxes[-1]["text"]
    assert bn.message_boxes[-1]["icon"] == bn.MessageBoxIcon.ErrorIcon


def test_unexpected_errors_are_reported(live, monkeypatch, tmp_path):
    _, view = live

    def boom(*args, **kwargs):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(adapter, "image_source", boom)
    plugin.scan_command(view)
    assert "Scan IAT failed unexpectedly: kaboom" in bn.message_boxes[-1]["text"]
    assert bn.log.find("error", "Traceback")
    monkeypatch.undo()
    monkeypatch.setattr(adapter, "rebuild_view", boom)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "x.exe"))
    plugin.rebuild_command(view)
    assert "Rebuild PE failed unexpectedly: kaboom" in bn.message_boxes[-1]["text"]
    assert not adapter.session_lock(view).locked()


def test_errors_and_cancellation_inside_tasks(live, monkeypatch):
    _, view = live

    def cancelled(*args, **kwargs):
        raise Cancelled("stop")

    monkeypatch.setattr(adapter, "scan_view", cancelled)
    plugin.scan_command(view)
    assert bn.log.find("info", "Scan IAT was cancelled")

    def failing(*args, **kwargs):
        raise adapter.AdapterError("no exports")

    monkeypatch.setattr(adapter, "scan_view", failing)
    plugin.annotate_command(view)
    assert bn.message_boxes[-1]["text"] == "Annotate IAT Slots: no exports"
    task = bn.BackgroundTaskThread.started[-1]
    assert task.error == "no exports"


def test_failed_task_start_releases_the_lock(live, monkeypatch):
    _, view = live

    def refuse(self):
        raise RuntimeError("no threads")

    monkeypatch.setattr(bn.BackgroundTaskThread, "start", refuse)
    plugin.scan_command(view)
    assert not adapter.session_lock(view).locked()
    monkeypatch.setattr(plugin, "_Task", refuse)
    plugin.scan_command(view)
    assert not adapter.session_lock(view).locked()


def test_cancel_through_the_task(live):
    _, view = live
    bn.BackgroundTaskThread.cancel_after_updates = 1
    plugin.scan_command(view)
    task = bn.BackgroundTaskThread.started[-1]
    assert task.is_cancelled() is True
    assert bn.log.find("info", "was cancelled")


def test_settings_change_the_output(live, tmp_path):
    process, view = live
    settings = bn.Settings()
    assert settings.set_bool(plugin.SETTING_TRIM, True)
    assert settings.set_bool(plugin.SETTING_CLEAR_DYNAMIC_BASE, True)
    assert settings.set_string(plugin.SETTING_SECTION_NAME, ".pebr")
    output = tmp_path / "set.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(view)
    with open(output, "rb") as handle:
        header = parse_pe_header(handle.read())
    assert header.sections[-1].name == ".pebr"
    assert not header.dll_characteristics & DLLCHAR_DYNAMIC_BASE
    assert os.path.getsize(output) < 0x4000


def test_options_from_settings_fall_back_to_defaults(live, monkeypatch):
    settings = bn.Settings()
    options = plugin.options_from_settings()
    assert (options.max_gap, options.min_run, options.import_section_name) == (1, 1, DEFAULT_IMPORT_SECTION_NAME)
    settings.set_integer(plugin.SETTING_MAX_GAP, 1000)
    settings.set_integer(plugin.SETTING_MIN_RUN, 0)
    settings.set_string(plugin.SETTING_SECTION_NAME, "much too long")
    options = plugin.options_from_settings(rebuild_imports=False)
    assert (options.max_gap, options.min_run, options.import_section_name) == (1, 1, DEFAULT_IMPORT_SECTION_NAME)
    assert options.rebuild_imports is False
    settings.set_string(plugin.SETTING_SECTION_NAME, "\u0100x")
    assert plugin.options_from_settings().import_section_name == DEFAULT_IMPORT_SECTION_NAME

    def broken(*args, **kwargs):
        raise RuntimeError("no settings")

    monkeypatch.setattr(bn, "Settings", broken)
    assert plugin.options_from_settings() == plugin.RebuildOptions()


def test_message_helpers_without_ui(live):
    _, view = live
    bn.set_ui_enabled(False)
    plugin._message(view, "T", "text")
    assert bn.message_boxes == [] and bn.log.find("info", "text")
    assert plugin._as_text(None) is None and plugin._as_text(b"a\xff") == "a\ufffd" and plugin._as_text(5) == "5"


def test_ui_check_survives_a_broken_api(monkeypatch):
    def broken():
        raise RuntimeError("headless")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert plugin._ui_enabled() is False
