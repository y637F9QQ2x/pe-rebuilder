"""The new plugin commands and the safer rebuild flow, against the fake API."""

from __future__ import annotations

import json
import os
import struct

import binaryninja as bn
import pytest
from binaryninja import debugger

from _scenario import make_process
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder import plugin
from pe_rebuilder.core.import_builder import parse_imports
from pe_rebuilder.core.module_map import ModuleSpec, dump_module_map
from pe_rebuilder.core.pe_parser import parse_pe_header

MAIN_PATH = "C:\\samples\\packed.exe"


def _modules(process):
    modules = [debugger.DebugModule(MAIN_PATH, "packed.exe", process.main_base, process.main.size_of_image)]
    for dll, (built, base, _) in process.dlls.items():
        modules.append(debugger.DebugModule(f"Z:\\nonexistent\\System32\\{dll}", dll, base, built.size_of_image))
    return modules


@pytest.fixture
def live():
    process = make_process()
    view = bn.FakeBinaryView(process.regions(), file=bn.FakeFileMetadata("C:\\db\\packed.bndb", MAIN_PATH))
    debugger.attach(view, modules=_modules(process), ip=process.main_base + 0x1010)
    plugin._register_settings()
    return process, view


@pytest.fixture
def offline():
    plugin._register_settings()

    def make(**kwargs):
        process = make_process(**kwargs)
        raw = bn.FakeBinaryView([(0, process.image)], view_type="Raw", file=bn.FakeFileMetadata("C:\\dumps\\dump.bin"))
        return process, raw

    return make


def _imports(path) -> dict[int, tuple[str, str]]:
    with open(path, "rb") as handle:
        return {entry.rva: (entry.module, entry.name) for entry in parse_imports(handle.read())}


def _entry_point(path) -> int:
    with open(path, "rb") as handle:
        return parse_pe_header(handle.read()).entry_point


# ------------------------------------------------------------- entry points


def test_the_entry_point_is_remembered_only_after_the_save_dialog(live, tmp_path):
    process, view = live
    plugin.rebuild_with_oep_here(view, process.main_base + 0x1010)  # the dialog is cancelled
    assert "oep_rva" not in adapter.load_state(view) and bn.BackgroundTaskThread.started == []
    output = tmp_path / "oep.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_with_oep_here(view, process.main_base + 0x1010)
    assert adapter.load_state(view)["oep_rva"] == 0x1010
    assert "picked with Rebuild PE with Entry Point Here" in bn.reports[-1]["contents"]
    again = tmp_path / "again.exe"
    bn.queue_answers("get_save_filename_input", str(again))
    plugin.rebuild_command(view)
    assert _entry_point(again) == 0x1010
    assert "remembered from an earlier run" in bn.reports[-1]["contents"]
    assert plugin._has_oep(view) is True
    plugin.clear_oep_command(view)
    assert plugin._has_oep(view) is False and "forgotten" in bn.message_boxes[-1]["text"]
    third = tmp_path / "third.exe"
    bn.queue_answers("get_save_filename_input", str(third))
    plugin.rebuild_command(view)
    assert _entry_point(third) == process.main.entry_rva
    assert "the header's AddressOfEntryPoint" in bn.reports[-1]["contents"]


def test_an_entry_point_is_not_remembered_when_nothing_is_written(live, tmp_path):
    """Declining "Write anyway?" writes nothing, so nothing is remembered."""
    process, view = live
    image = bytearray(process.image)
    for rva in process.expected:
        struct.pack_into("<Q", image, rva, 0)
    view.write(process.main_base, bytes(image))
    output = tmp_path / "declined.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_with_oep_here(view, process.main_base + 0x1010)  # "Write anyway?" is answered No
    assert "Write declined.exe anyway?" in bn.message_boxes[-1]["text"]
    assert not output.exists() and "oep_rva" not in adapter.load_state(view)


def test_an_entry_point_is_not_remembered_when_the_rebuild_fails(live, tmp_path, monkeypatch):
    from pe_rebuilder.core.errors import BuildError

    process, view = live

    def failing(*args, **kwargs):
        raise BuildError("the self-check failed")

    monkeypatch.setattr(adapter, "rebuild_view", failing)
    output = tmp_path / "failed.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_with_oep_here(view, process.main_base + 0x1010)
    assert "the self-check failed" in bn.log.find("error")[-1]
    assert not output.exists() and "oep_rva" not in adapter.load_state(view)


def test_a_remembered_entry_point_outside_the_image_is_reported(live, tmp_path):
    _, view = live
    adapter.save_state(view, oep_rva=0x7FFF0000)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "x.exe"))
    plugin.rebuild_command(view)
    assert bn.log.find("warn", "remembered entry point RVA 0x7fff0000 is outside")


def test_entry_point_here_in_a_view_that_is_not_rebased(live, tmp_path):
    process, view = live
    view._image_base = 0x140000000  # the static view; the process has the module elsewhere
    bn.queue_answers("get_save_filename_input", str(tmp_path / "static.exe"))
    plugin.rebuild_with_oep_here(view, 0x140001010)
    assert _entry_point(tmp_path / "static.exe") == 0x1010
    plugin.rebuild_with_oep_here(view, process.main_base + 0x1010)  # a process address is not in this view
    assert "outside the module image (0x140000000-" in bn.log.find("error")[-1]


def test_rebuild_with_the_current_ip(live, tmp_path):
    process, view = live
    output = tmp_path / "ip.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_at_ip_command(view)
    assert _entry_point(output) == 0x1010 and adapter.load_state(view)["oep_rva"] == 0x1010
    assert "the debugger's current instruction pointer" in bn.reports[-1]["contents"]
    debugger.attach(view, modules=_modules(process), ip=0x7FFB00001000)  # inside ntdll
    plugin.rebuild_at_ip_command(view)  # asked whether to rebuild ntdll instead; answered No
    question = bn.message_boxes[-1]
    assert question["buttons"] == bn.MessageBoxButtonSet.YesNoButtonSet
    assert "is not inside packed.exe" in question["text"] and "Rebuild ntdll.dll with it as its entry point?" in question["text"]
    assert not bn.log.find("error")
    ntdll = tmp_path / "ntdll.dll"
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    bn.queue_answers("get_save_filename_input", str(ntdll))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)  # ntdll imports nothing: write anyway
    plugin.rebuild_at_ip_command(view)
    assert _entry_point(ntdll) == 0x1000  # the IP, not ntdll's header entry point
    assert "the debugger's current instruction pointer" in bn.reports[-1]["contents"]
    assert bn.reports[-1]["title"] == "PE Rebuilder: Rebuild Module"
    assert adapter.load_state(view)["oep_rva"] == 0x1010  # another module's entry point is not remembered
    bn.set_ui_enabled(False)
    plugin.rebuild_at_ip_command(view)  # no one to ask: an error that explains
    assert "but inside ntdll.dll" in bn.log.find("error")[-1]
    bn.set_ui_enabled(True)
    debugger.attach(view, modules=_modules(process), ip=0x10000)  # in no module or image
    plugin.rebuild_at_ip_command(view)
    assert "is not inside packed.exe" in bn.log.find("error")[-1] and "any other module" in bn.log.find("error")[-1]
    debugger.reset()
    plugin.rebuild_at_ip_command(view)
    assert "reports no instruction pointer" in bn.log.find("error")[-1]


# ------------------------------------------------------- other modules / PEs


def test_rebuild_module(live, tmp_path):
    process, view = live
    output = tmp_path / "user32.dll"
    bn.queue_answers("get_choice_input", 1, 0)  # USER32, the header's entry point
    bn.queue_answers("get_save_filename_input", str(output))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)  # USER32 imports nothing: write anyway
    plugin.rebuild_module_command(view)
    assert "Write user32.dll anyway?" in bn.message_boxes[-1]["text"]
    choice = [args for name, args in bn.interaction_calls if name == "get_choice_input"][0]
    assert choice[2][0] == f"packed.exe at {process.main_base:#x}"
    save = [args for name, args in bn.interaction_calls if name == "get_save_filename_input"][-1]
    assert save[2] == "USER32_rebuilt.dll"
    assert output.exists() and "Rebuild Module" in bn.reports[-1]["title"]
    plugin.rebuild_module_command(view)  # cancelled choice
    bn.queue_answers("get_choice_input", 99)
    plugin.rebuild_module_command(view)  # out of range: treated as cancelled
    assert not bn.log.find("error")
    debugger.attach(view, modules=[])
    plugin.rebuild_module_command(view)
    assert "reports no modules" in bn.log.find("error")[-1]
    debugger.reset()
    plugin.rebuild_module_command(view)
    assert "not connected" in bn.log.find("error")[-1]


def test_rebuild_pe_at_an_address(live, offline, tmp_path):
    process, view = live
    output = tmp_path / "manual.exe"
    bn.queue_answers("get_address_input", process.main_base)
    bn.queue_answers("get_choice_input", 0)  # the header's entry point
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_at_address_command(view)
    assert _imports(output) == process.expected
    prompt = [args for name, args in bn.interaction_calls if name == "get_address_input"][0][0]
    assert "process memory" in prompt
    plugin.rebuild_at_address_command(view)  # cancelled
    bn.queue_answers("get_address_input", process.main_base + 0x1000)
    plugin.rebuild_at_address_command(view)
    assert "no PE image" in bn.log.find("error")[-1]
    _, raw = offline()
    unwritten = tmp_path / "unwritten.exe"
    bn.queue_answers("get_address_input", 0)
    bn.queue_answers("get_choice_input", 0, 0)  # the ImageBase in its headers, the header's entry point
    bn.queue_answers("get_save_filename_input", str(unwritten))
    plugin.rebuild_at_address_command(raw)  # no exports and no import directory
    assert "No export information" in bn.log.find("error")[-1]
    assert not unwritten.exists()


# -------------------------------------------------- safer rebuild behaviour


def test_no_export_information_stops_before_writing(offline, tmp_path):
    """Whether the import directory in memory can replace the missing export
    information is checked in the background task (it reads the whole image),
    so the error comes after the save dialog - and nothing is written."""
    _, raw = offline()
    output = tmp_path / "none.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(raw)
    assert bn.log.find("error")[-1] == (
        "Rebuild PE: No export information: connect the debugger, or load a module map with PE Rebuilder > "
        "Load Module Map..."
    )
    assert not output.exists()
    assert not adapter.session_lock(raw).locked()


def test_an_intact_import_directory_is_enough_offline(offline, tmp_path):
    process, raw = offline(wipe_imports=False)
    adapter.save_state(raw, base=process.main_base)
    output = tmp_path / "directory.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(raw)
    assert _imports(output) == process.expected
    assert bn.log.find("warn", "only the import directory found in memory is used")


def test_nothing_found_asks_before_writing(live, tmp_path):
    process, view = live
    image = bytearray(process.image)
    for rva in process.expected:
        struct.pack_into("<Q", image, rva, 0)
    view.write(process.main_base, bytes(image))
    output = tmp_path / "empty.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(view)  # the question is answered No
    question = bn.message_boxes[-1]
    assert question["buttons"] == bn.MessageBoxButtonSet.YesNoButtonSet and "Write empty.exe anyway?" in question["text"]
    assert not output.exists() and bn.log.find("warn", "nothing was written")
    assert bn.reports[-1]["title"] == "PE Rebuilder: Rebuild PE" and "(not written)" in bn.reports[-1]["contents"]
    assert "**Imports were NOT rebuilt:**" in bn.reports[-1]["contents"]
    bn.queue_answers("get_save_filename_input", str(output))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.rebuild_command(view)
    assert output.exists() and bn.log.find("info", "imports NOT rebuilt")
    output.unlink()
    bn.set_ui_enabled(False)
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(view)
    assert not output.exists()


def test_reports_are_tied_to_the_view_with_links(live, tmp_path):
    process, view = live
    plugin.scan_command(view)
    report = bn.reports[-1]
    assert report["view"] is view
    first = process.main_base + min(process.expected)
    assert f"[{first:#x}](binaryninja://?expr={first:#x})" in report["contents"]
    assert "## Inputs" in report["contents"] and "Settings: defaults" in report["contents"]
    bn.queue_answers("get_save_filename_input", str(tmp_path / "r.exe"))
    plugin.rebuild_command(view)
    assert bn.reports[-1]["view"] is view and "- Export source: the debugger" in bn.reports[-1]["contents"]


def test_reports_fall_back_to_the_global_api(live, monkeypatch):
    _, view = live

    def broken(*args):
        raise RuntimeError("no report view")

    monkeypatch.setattr(view, "show_markdown_report", broken, raising=False)
    plugin.scan_command(view)
    assert "view" not in bn.reports[-1]


def test_reports_show_both_addresses_for_raw_dumps(offline, tmp_path):
    process, raw = offline()
    specs = []
    for dll, (built, base, _) in process.dlls.items():
        (tmp_path / dll).write_bytes(built.data)
        specs.append(ModuleSpec(dll, base, path=str(tmp_path / dll)))
    (tmp_path / "m.json").write_text(dump_module_map(specs), encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(tmp_path / "m.json"))
    plugin.load_map_command(raw)
    plugin.scan_command(raw)
    contents = bn.reports[-1]["contents"]
    first = min(process.expected)
    assert "| View address | Process address |" in contents
    assert f"| [{first:#x}](binaryninja://?expr={first:#x}) | {process.main_base + first:#x} |" in contents


# ----------------------------------------------------------- scans and overrides


def test_scan_in_selection_and_overrides(live, tmp_path):
    process, view = live
    slots = sorted(process.expected)
    assert plugin._has_last_scan(view) is False
    plugin.scan_selection_command(view, process.main_base + slots[0], 16)
    contents = bn.reports[-1]["contents"]
    assert "2 IAT slots in 1 run" in contents and "- Scanned: the selection" in contents
    assert plugin._has_last_scan(view) is True
    template = tmp_path / "overrides.json"
    bn.queue_answers("get_save_filename_input", str(template))
    plugin.save_overrides_command(view)
    document = json.loads(template.read_text(encoding="utf-8"))
    assert document["mode"] == "replace" and list(document["slots"]) == [f"{slots[0]:#x}", f"{slots[1]:#x}"]
    document["mode"] = "merge"
    document["slots"] = {f"{slots[0]:#x}": "drop"}
    template.write_text(json.dumps(document), encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(template))
    plugin.load_overrides_command(view)
    assert "0 slot override(s) and 1 drop(s) (merge mode)" in bn.message_boxes[-1]["text"]
    assert plugin._has_overrides(view) is True
    output = tmp_path / "o.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(view)
    assert slots[0] not in _imports(output) and len(_imports(output)) == len(slots) - 1
    plugin.clear_overrides_command(view)
    assert plugin._has_overrides(view) is False and adapter.stored_overrides(view) is None
    plugin.scan_selection_command(view, process.main_base, 2)
    assert "select the IAT" in bn.log.find("error")[-1]


def test_save_overrides_needs_a_scan(live):
    _, view = live
    plugin.save_overrides_command(view)
    assert "run Scan IAT" in bn.log.find("error")[-1]


def test_annotate_messages(live):
    process, view = live
    first = process.main_base + min(process.expected)
    view.set_comment_at(first, "mine")
    plugin.annotate_command(view)
    text = bn.message_boxes[-1]["text"]
    assert text.startswith("Named 5 IAT slots (the IAT line was added to 1 existing comment(s)).")
    assert "Undo reverts all of it in one step." in text
    image = bytearray(process.image)
    for rva in process.expected:
        struct.pack_into("<Q", image, rva, 0)
    view.write(process.main_base, bytes(image))
    plugin.annotate_command(view)
    assert bn.message_boxes[-1]["text"].startswith("No IAT slots were found, so nothing was named.")


# --------------------------------------------------------- per-view state


def test_set_and_clear_module_base(live, offline):
    process, view = live
    bn.queue_answers("get_address_input", 0x7FF700000000)
    plugin.set_base_command(view)
    prompt = [args for name, args in bn.interaction_calls if name == "get_address_input"][0][0]
    assert "With the debugger connected it selects the module" in prompt and f"Current: {process.main_base:#x} (detected)" in prompt
    assert "No module of the debugged process is loaded there" in bn.message_boxes[-1]["text"]
    assert plugin._has_base(view) is True
    bn.queue_answers("get_address_input", process.main_base)
    plugin.set_base_command(view)
    prompt = [args for name, args in bn.interaction_calls if name == "get_address_input"][-1][0]
    assert "Current: 0x7ff700000000 (set by hand)" in prompt
    assert "No module" not in bn.message_boxes[-1]["text"]
    plugin.clear_base_command(view)
    assert plugin._has_base(view) is False and f"now {process.main_base:#x}" in bn.message_boxes[-1]["text"]
    process, raw = offline()
    bn.queue_answers("get_address_input", None)
    plugin.set_base_command(raw)
    prompt = [args for name, args in bn.interaction_calls if name == "get_address_input"][-1][0]
    assert "It becomes the ImageBase of the rebuilt file" in prompt
    debugger.attach(view, modules=[])
    assert plugin._auto_base(view) == "none detected"


def test_load_module_map_explains_how_it_is_used(live, offline, tmp_path):
    process, raw = offline()
    specs = [ModuleSpec("gone.dll", 0x10000, path=str(tmp_path / "gone.dll"))]
    for dll, (built, base, _) in process.dlls.items():
        (tmp_path / dll).write_bytes(built.data)
        specs.append(ModuleSpec(dll, base, path=str(tmp_path / dll)))
    map_path = tmp_path / "m.json"
    map_path.write_text(dump_module_map(specs), encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(map_path))
    plugin.load_map_command(raw)
    box = bn.message_boxes[-1]
    assert "Stored the module map" in box["text"] and "4 module(s)" in box["text"]
    assert "1 are missing now" in box["text"] and box["icon"] == bn.MessageBoxIcon.ErrorIcon
    os.remove(map_path)
    adapter.save_state(raw, base=process.main_base)
    output = tmp_path / "out.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_command(raw)
    assert _imports(output) == process.expected  # the stored copy was used
    _, view = live
    good = tmp_path / "good.json"
    good.write_text(dump_module_map(specs[1:]), encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(good))
    plugin.load_map_command(view)
    assert "until it disconnects, exports are read from the process" in bn.message_boxes[-1]["text"]
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe")
    bn.queue_answers("get_open_filename_input", str(bad))
    plugin.load_map_command(view)
    assert "not UTF-8" in bn.log.find("error")[-1]


def test_load_module_map_limits(live, tmp_path, monkeypatch):
    _, view = live
    monkeypatch.setattr(plugin, "MAX_MODULE_MAP_SIZE", 4)
    big = tmp_path / "big.json"
    big.write_text("{}" * 10, encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(big))
    plugin.load_map_command(view)
    assert "is larger than 4 bytes" in bn.log.find("error")[-1]


def test_save_module_map_with_and_without_exports(live, tmp_path):
    _, view = live
    output = tmp_path / "map.json"
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.save_map_command(view)
    assert "with the exports read from process memory" in bn.message_boxes[-1]["text"]
    assert json.loads(output.read_text(encoding="utf-8"))["version"] == 3  # with hints and aliases
    bn.Settings().set_bool(plugin.SETTING_EMBED_EXPORTS, False)
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.save_map_command(view)
    assert "with paths only" in bn.message_boxes[-1]["text"]


# --------------------------------------------------------------- settings


def test_invalid_settings_are_reported(live, tmp_path):
    _, view = live
    settings = bn.Settings()
    settings.set_string(plugin.SETTING_RELOCATIONS, "sometimes")
    settings.set_string(plugin.SETTING_SECTION_NAME, "much too long")
    settings.set_integer(plugin.SETTING_MAX_GAP, 500)
    settings.set_integer(plugin.SETTING_MIN_RUN, 0)
    settings.set_bool(plugin.SETTING_TRIM, True)
    problems: list[str] = []
    options = plugin.options_from_settings(problems=problems)
    assert options.relocations == "auto" and options.import_section_name == ".imports"
    assert problems == [
        "setting iatMaxGap 500 is outside 0-64; using 1",
        "setting iatMinRun 0 is outside 1-1024; using 1",
        "setting importSectionName 'much too long' is not 1 to 8 Latin-1 characters; using .imports",
        "setting relocations 'sometimes' is not one of auto, keep, strip; using auto",
    ]
    bn.queue_answers("get_save_filename_input", str(tmp_path / "s.exe"))
    plugin.rebuild_command(view)
    contents = bn.reports[-1]["contents"]
    assert "setting relocations 'sometimes' is not one of" in contents
    assert "trimTrailingZeros = on" in contents and "relocations = sometimes" in contents
    plugin.scan_command(view)
    assert "setting iatMaxGap 500" in bn.reports[-1]["contents"]
    assert bn.log.find("warn", "setting importSectionName")


def test_predicates(live, offline):
    process, view = live
    _, raw = offline()
    elf = bn.FakeBinaryView([(0, b"\x7fELF" + bytes(60))], view_type="ELF")
    assert plugin._pe_like(view) and plugin._pe_like(raw) and not plugin._pe_like(elf)
    assert plugin._debugging(view) and not plugin._debugging(raw)
    assert plugin._selection(view, 0, 8) and not plugin._selection(view, 0, 2) and not plugin._selection(elf, 0, 8)
    for predicate in (plugin._has_base, plugin._has_oep, plugin._has_overrides, plugin._has_module_map, plugin._has_last_scan):
        assert predicate(raw) is False
    table = {name.split("\\", 1)[1]: is_valid for _, name, _, _, is_valid in plugin.command_table()}
    assert table["Rebuild Module..."] is plugin._debugging
    assert table["Save Module Map from Debugger..."] is plugin._debugging
    assert table["Rebuild PE..."] is plugin._pe_like and table["Rebuild PE at Address..."] is None
