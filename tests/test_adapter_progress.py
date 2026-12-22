"""bn_adapter and plugin: per-module progress while exports are read from the
process, progress and cancellation while IAT slots are named, and the report
note for an API set schema of an older version."""

from __future__ import annotations

import struct

import binaryninja as bn
import pytest
from binaryninja import debugger

from _scenario import make_process
from test_core_apiset import CONTRACTS, schema
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder import plugin
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.rebuild import RebuildOptions

MAIN_PATH = "C:\\samples\\packed.exe"
SCHEMA_AT = 0x7FF7_F000_2000
PEB_AT = 0x7FF7_F000_1000
TEB_AT = 0x7FF7_F000_0000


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


def _expected_export_steps(process, view):
    """One step per module of the process (sorted by base), the module of the
    view itself left out."""
    modules = adapter.image_source(view).modules
    total = len(modules)
    return [
        f"reading exports {number}/{total}: {module.name}"
        for number, module in enumerate(modules, 1)
        if module.base != process.main_base
    ]


# ------------------------------------------------------------ export progress


def test_exports_from_process_reports_each_module():
    process, view = _live()
    source = adapter.image_source(view)
    steps = []
    modules, notes = adapter.exports_from_process(
        view, source.modules, exclude_base=process.main_base, progress=steps.append
    )
    assert notes == [] and len(modules) == len(process.dlls)
    assert steps == _expected_export_steps(process, view)  # the excluded module is not reported
    quiet, _ = adapter.exports_from_process(view, source.modules, exclude_base=process.main_base)
    assert [module.name for module in quiet] == [module.name for module in modules]


def test_collect_exports_passes_progress_only_for_the_process():
    process, view = _live()
    steps = []
    collection = adapter.collect_exports(view, adapter.image_source(view), progress=steps.append)
    assert steps == _expected_export_steps(process, view)
    assert collection.exports == adapter.collect_exports(view, adapter.image_source(view)).exports


def test_scan_and_rebuild_keep_their_steps_and_report_exports_separately():
    process, view = _live()
    steps, exported = [], []
    adapter.scan_view(
        view, adapter.image_source(view), options=RebuildOptions(), progress=steps.append, export_progress=exported.append
    )
    assert steps == ["reading the image", "reading exports", "scanning for IAT slots"]
    assert exported == _expected_export_steps(process, view)
    steps, exported = [], []
    adapter.rebuild_view(
        view, adapter.image_source(view), options=RebuildOptions(), progress=steps.append, export_progress=exported.append
    )
    assert steps == ["reading the image", "reading exports", "rebuilding"]
    assert exported == _expected_export_steps(process, view)


def test_the_scan_command_shows_each_module():
    process, view = _live()
    plugin._register_settings()
    plugin.scan_command(view)
    history = bn.BackgroundTaskThread.started[-1].progress_history
    for step in _expected_export_steps(process, view):
        assert f"PE Rebuilder: {step}" in history


# ------------------------------------------------------ annotation progress


def _entries(count):
    return [IATEntry(0x3000 + 8 * index, "KERNEL32.dll", f"Function{index}") for index in range(count)]


def test_annotation_reports_progress():
    _, view = _live()
    source = adapter.image_source(view)
    steps = []
    entries = _entries(2 * adapter.ANNOTATION_PROGRESS_EVERY + 2)
    outcome = adapter.annotate_slots(view, source, entries, progress=steps.append, is_cancelled=lambda: False)
    total = len(entries)
    assert steps == [f"naming IAT slots {number}/{total}" for number in (1, 65, 129)]
    assert (outcome.named, outcome.total, outcome.cancelled) == (total, total, False)


def test_annotation_without_callbacks_counts_every_slot():
    _, view = _live()
    outcome = adapter.annotate_slots(view, adapter.image_source(view), _entries(3))
    assert (outcome.named, outcome.total, outcome.cancelled) == (3, 3, False)


def test_cancelled_annotation_keeps_the_slots_named_so_far():
    process, view = _live()
    source = adapter.image_source(view)
    polls = []

    def is_cancelled():
        polls.append(1)
        return len(polls) > 3

    entries = _entries(10)
    outcome = adapter.annotate_slots(view, source, entries, is_cancelled=is_cancelled)
    assert (outcome.named, outcome.total, outcome.cancelled) == (3, 10, True)
    base = source.annotation_base
    for entry in entries[:3]:
        assert view.get_symbol_at(base + entry.rva).short_name == entry.name
    assert view.get_symbol_at(base + entries[3].rva) is None


def test_cancelled_at_once_names_nothing():
    _, view = _live()
    outcome = adapter.annotate_slots(view, adapter.image_source(view), _entries(4), is_cancelled=lambda: True)
    assert (outcome.named, outcome.total, outcome.cancelled) == (0, 4, True)


def test_the_annotate_command_reports_a_cancelled_run():
    process, view = _live()
    plugin._register_settings()
    plugin.annotate_command(view)
    history = bn.BackgroundTaskThread.started[-1].progress_history
    total = len(process.expected)
    first = history.index(f"PE Rebuilder: naming IAT slots 1/{total}")
    assert bn.message_boxes[-1]["text"] == f"Named {total} IAT slots."

    _, again = _live(process)
    bn.BackgroundTaskThread.cancel_after_updates = first  # cancelled right after naming starts
    plugin.annotate_command(again)
    assert bn.message_boxes[-1]["text"] == (
        f"Named 1 of {total} IAT slots before the command was cancelled. Undo reverts all of it in one step."
    )


# ------------------------------------------------- API set schema versions


def _old_schema(version):
    return struct.pack("<IIII", version, 0x100, 0, 1) + bytes(0x100)


@pytest.mark.parametrize("version", [2, 4])
def test_an_older_schema_at_the_peb_is_named_in_the_report(monkeypatch, version):
    regions = [
        (TEB_AT, bytes(0x60) + struct.pack("<Q", PEB_AT)),
        (PEB_AT, bytes(0x68) + struct.pack("<Q", SCHEMA_AT)),
        (SCHEMA_AT, _old_schema(version)),
    ]
    _, view = _live(extra_regions=regions, registers={"gsbase": TEB_AT})
    monkeypatch.setattr(adapter, "_local_api_sets", lambda: {"api-ms-win-x-l1-1": "kernelbase.dll"})
    table, description = adapter._api_sets(view, adapter.image_source(view), 8)
    assert table == {"api-ms-win-x-l1-1": "kernelbase.dll"}
    assert description == (
        f"apisetschema.dll of this computer (the debugged process's schema is version {version}, which is not read: "
        "only version 6 (Windows 10 and later) is supported; 1 contracts)"
    )
    monkeypatch.setattr(adapter, "_local_api_sets", lambda: None)
    table, description = adapter._api_sets(view, adapter.image_source(view), 8)
    assert table is None
    assert description == (
        f"not available (the debugged process's schema is version {version}, which is not read: only version 6 "
        "(Windows 10 and later) is supported); API set forwarders are resolved by function name"
    )


def test_an_older_schema_is_found_through_the_backend_peb(monkeypatch):
    regions = [(PEB_AT, bytes(0x68) + struct.pack("<Q", SCHEMA_AT)), (SCHEMA_AT, _old_schema(4))]
    _, view = _live(extra_regions=regions, backend={"r $peb": "$peb=00007ff7f0001000"})
    controller = debugger.DebuggerController(view)
    assert adapter._unsupported_schema_version(controller, view, 8) == 4


def test_no_note_without_an_older_schema(monkeypatch):
    monkeypatch.setattr(adapter, "_local_api_sets", lambda: None)
    for head in (struct.pack("<I", 1), struct.pack("<I", 7), b""):
        regions = [(TEB_AT, bytes(0x60) + struct.pack("<Q", PEB_AT)), (PEB_AT, bytes(0x68) + struct.pack("<Q", SCHEMA_AT))]
        if head:
            regions.append((SCHEMA_AT, head + bytes(0x10)))
        _, view = _live(extra_regions=regions, registers={"gsbase": TEB_AT})
        controller = debugger.DebuggerController(view)
        assert adapter._unsupported_schema_version(controller, view, 8) == 0
        assert adapter._api_sets(view, adapter.image_source(view), 8) == (
            None, "not available; API set forwarders are resolved by function name"
        )
    _, bare = _live(registers={"gsbase": TEB_AT})  # the TEB cannot be read: no PEB
    assert adapter._unsupported_schema_version(debugger.DebuggerController(bare), bare, 8) == 0


def test_a_version_6_schema_is_still_read():
    regions = [(PEB_AT, bytes(0x68) + struct.pack("<Q", SCHEMA_AT)), (SCHEMA_AT, schema(CONTRACTS))]
    _, view = _live(extra_regions=regions, backend={"r $peb": "$peb=00007ff7f0001000"})
    table, description = adapter._api_sets(view, adapter.image_source(view), 8)
    assert description.startswith("the debugged process (PEB ApiSetMap") and table
