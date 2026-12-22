"""Regression tests for defects found by the 2026-12 audit (adapter and plugin)."""

from __future__ import annotations

import json
import os
import struct

import binaryninja as bn
import pytest
from binaryninja import debugger

from _images import Image
from _scenario import make_process
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder import plugin
from pe_rebuilder.core import module_map
from pe_rebuilder.core.constants import DIR_BASERELOC
from pe_rebuilder.core.errors import Cancelled, ParseError
from pe_rebuilder.core.models import IATEntry

MAIN_PATH = "C:\\samples\\packed.exe"
SURROGATE = b"Func\xe9".decode("utf-8", errors="surrogateescape")
CJK_NAME = "\u65e5\u672c.dll"


def _modules(process, *extra):
    modules = [debugger.DebugModule(MAIN_PATH, "packed.exe", process.main_base, process.main.size_of_image)]
    for dll, (built, base, _) in process.dlls.items():
        modules.append(debugger.DebugModule(f"Z:\\nonexistent\\System32\\{dll}", dll, base, built.size_of_image))
    return modules + list(extra)


def _live(*extra):
    process = make_process()
    view = bn.FakeBinaryView(process.regions(), file=bn.FakeFileMetadata("C:\\db\\packed.bndb", MAIN_PATH))
    debugger.attach(view, modules=_modules(process, *extra), ip=process.main_base + 0x1010)
    plugin._register_settings()
    return process, view


def _errors():
    return bn.log.find("error")


# ------------------------------------------------------------ module maps


def test_an_oversized_module_map_names_the_setting_that_avoids_it(monkeypatch):
    _, view = _live()
    monkeypatch.setattr(module_map, "MAX_MODULE_MAP_SIZE", 200)
    with pytest.raises(ParseError, match="Embed Exports in Module Maps"):
        adapter.module_map_from_debugger(view)


def test_a_module_the_map_cannot_describe_is_left_out():
    odd = debugger.DebugModule("C:\\x\\readme.txt:payload.dll", "readme.txt:payload.dll", 0x7FF0_0000_0000, 0x1000)
    _, view = _live(odd)
    for embed in (True, False):
        notes: list[str] = []
        text = adapter.module_map_from_debugger(view, embed_exports=embed, notes=notes)
        names = [module["name"] for module in json.loads(text)["modules"]]
        assert "readme.txt:payload.dll" not in names and "packed.exe" in names
        assert any("readme.txt:payload.dll" in note and "left out" in note for note in notes)


def test_module_map_report_skips_network_paths_and_can_be_cancelled(tmp_path, monkeypatch):
    document = json.dumps({
        "format": module_map.FORMAT, "version": 1,
        "modules": [{"name": "a.dll", "base": "0x10000", "path": "\\\\10.255.255.1\\s\\a.dll"},
                    {"name": "b.dll", "base": "0x20000", "path": "missing.dll"}],
    })
    checked: list[str] = []
    real = os.path.isfile
    monkeypatch.setattr(os.path, "isfile", lambda path: checked.append(path) or real(path))
    count, missing, _ = adapter.module_map_report(document, str(tmp_path / "map.json"))
    assert count == 2 and missing == [str(tmp_path / "missing.dll")]
    assert not any(path.startswith("\\\\") for path in checked)
    with pytest.raises(Cancelled):
        adapter.module_map_report(document, str(tmp_path / "map.json"), is_cancelled=lambda: True)


def _unchecked_map(tmp_path):
    document = json.dumps({
        "format": module_map.FORMAT, "version": 1,
        "modules": [{"name": "a.dll", "base": "0x10000", "path": "\\\\10.255.255.1\\s\\a.dll"},
                    {"name": "b.dll", "base": "0x20000", "path": "\\\\?\\UNC\\host\\s\\b.dll"},
                    {"name": "c.dll", "base": "0x30000", "path": "\\\\.\\pipe\\c.dll"},
                    {"name": "d.dll", "base": "0x40000", "path": "\\\\?\\C:\\no-such-dir\\d.dll"},
                    {"name": "e.dll", "base": "0x50000", "path": "//./D:/no-such-dir/e.dll"}],
    })
    path = tmp_path / "map.json"
    path.write_text(document, encoding="utf-8")
    return document, path


def _isfile_without_network(monkeypatch):
    checked: list[str] = []

    def isfile(path):
        assert adapter._LOCAL_LONG_PATH.match(path) or not path.startswith(("\\\\", "//")), path
        checked.append(path)
        return False

    monkeypatch.setattr(os.path, "isfile", isfile)
    return checked


def test_module_map_report_names_unchecked_paths_and_checks_long_local_paths(tmp_path, monkeypatch):
    document, path = _unchecked_map(tmp_path)
    checked = _isfile_without_network(monkeypatch)
    unchecked: list[str] = []
    count, missing, _ = adapter.module_map_report(document, str(path), unchecked=unchecked)
    local = ["\\\\?\\C:\\no-such-dir\\d.dll", "//./D:/no-such-dir/e.dll"]
    assert count == 5 and missing == local and checked == local
    assert unchecked == ["\\\\10.255.255.1\\s\\a.dll", "\\\\?\\UNC\\host\\s\\b.dll", "\\\\.\\pipe\\c.dll"]
    assert adapter.module_map_report(document, str(path))[1] == local  # the list is optional


def test_load_module_map_reports_the_paths_it_did_not_check(tmp_path, monkeypatch):
    _, view = _live()
    _, path = _unchecked_map(tmp_path)
    _isfile_without_network(monkeypatch)
    bn.queue_answers("get_open_filename_input", str(path))
    plugin.load_map_command(view)
    text = bn.message_boxes[-1]["text"]
    assert "2 are missing now" in text
    assert "3 network or device path(s) were not checked: \\\\10.255.255.1\\s\\a.dll" in text


# ---------------------------------------------- names Binary Ninja rejects


def test_names_with_non_utf8_bytes_reach_binary_ninja_as_valid_text():
    process, view = _live()
    source = adapter.image_source(view)
    entries = [IATEntry(0x3000, b"caf\xe9.dll".decode("utf-8", "surrogateescape"), SURROGATE)]
    assert adapter.annotate_iat(view, source, entries) == 1
    symbol = view.get_symbol_at(process.main_base + 0x3000)
    assert symbol.short_name == "Func\\xe9" and symbol.full_name == "caf\\xe9.dll!Func\\xe9"
    assert view.get_comment_at(process.main_base + 0x3000) == "IAT: caf\\xe9.dll!Func\\xe9"
    adapter.get_logger(view).log_warn(f"a note about {SURROGATE} and \ud800")
    assert bn.log.messages[-1][2] == "a note about Func\\xe9 and \ufffd"
    plugin._message(view, "Title", f"saved {SURROGATE}")
    assert bn.message_boxes[-1]["text"] == "saved Func\\xe9"
    assert adapter.bn_text("plain") == "plain"


def test_module_names_outside_latin1_can_be_chosen():
    other = debugger.DebugModule("C:\\x\\" + CJK_NAME, CJK_NAME, 0x7FF0_0000_0000, 0x1000)
    _, view = _live(other)
    errors = len(_errors())
    plugin.scan_module_command(view)  # the choice is cancelled
    plugin.rebuild_module_command(view)
    assert len(_errors()) == errors
    labels = [args[2] for name, args in bn.interaction_calls if name == "get_choice_input"]
    assert len(labels) == 2 and all("\\u65e5\\u672c.dll at 0x7ff000000000" in choices for choices in labels)


def test_rebuild_module_uses_the_views_own_module(monkeypatch):
    process, view = _live()
    started = []
    monkeypatch.setattr(plugin, "_start_rebuild", lambda bv, title, source, **kwargs: started.append(source))
    names = [module.name for module in adapter.debugger_modules(debugger.DebuggerController(view))]
    bn.queue_answers("get_choice_input", names.index("packed.exe"), 0)
    plugin.rebuild_module_command(view)
    bn.queue_answers("get_choice_input", names.index("KERNEL32.dll"), 0)
    plugin.rebuild_module_command(view)
    assert [source.kind for source in started] == ["view", "module"]
    assert started[0].load_base == process.main_base


# ------------------------------------------------------------- disk view


class _Alias:
    """A second wrapper of the same core view, as ``file.raw`` returns one."""

    def __init__(self, view):
        self._view = view

    def __getattr__(self, name):
        return getattr(self._view, name)

    def __eq__(self, other):
        return other is self._view or other is self


def test_the_raw_view_itself_is_not_taken_for_the_file_on_disk():
    image = Image()
    raw = bn.FakeBinaryView([(0, image.bytes())], view_type="Raw", file=bn.FakeFileMetadata("C:\\dumps\\d.bin"))
    raw.file.raw = _Alias(raw)
    assert adapter._disk_view(raw) is None


# ------------------------------------------------- base inference off the UI


def _relocated_image():
    loaded_at = 0x7FF6_5550_0000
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
    return image, loaded_at


def _count_inference(monkeypatch):
    calls = []
    real = adapter.infer_load_base

    def counting(*args, **kwargs):
        calls.append(kwargs.get("is_cancelled"))
        return real(*args, **kwargs)

    monkeypatch.setattr(adapter, "infer_load_base", counting)
    return calls


def test_rebuild_at_address_infers_the_base_once_behind_a_progress_dialog(monkeypatch):
    image, loaded_at = _relocated_image()
    raw = bn.FakeBinaryView([(0x10000, image.bytes())], view_type="Raw", file=bn.FakeFileMetadata("d.bndb", "d.bin"))
    plugin._register_settings()
    calls = _count_inference(monkeypatch)
    started = []
    monkeypatch.setattr(plugin, "_start_rebuild", lambda bv, title, source, **kwargs: started.append(source))
    bn.queue_answers("get_address_input", 0x10000)
    bn.queue_answers("get_choice_input", 0, 0)  # where the pointers point; the header's entry point
    plugin.rebuild_at_address_command(raw)
    assert len(calls) == 1 and calls[0] is not None  # once, and cancellable
    assert bn.progress_dialogs == ["PE Rebuilder: Rebuild PE at Address"]
    labels = [args[2] for name, args in bn.interaction_calls if name == "get_choice_input"][0]
    assert labels[0] == f"{loaded_at:#x} (where its relocated pointers point)"
    assert started[0].base_origin == adapter.BASE_PENDING  # settled again in the background task
    bn.progress_cancelled = True
    errors = len(_errors())
    bn.queue_answers("get_address_input", 0x10000)
    plugin.rebuild_at_address_command(raw)
    assert len(started) == 1 and len(_errors()) == errors


def test_an_image_below_a_selected_address_is_not_inferred_in_the_callback(monkeypatch):
    first, _ = _relocated_image()
    second, _ = _relocated_image()
    raw = bn.FakeBinaryView(
        [(0x10000, first.bytes()), (0x400000, second.bytes())], view_type="Raw",
        file=bn.FakeFileMetadata("d.bndb", "d.bin"),
    )
    calls = _count_inference(monkeypatch)
    source, rva = adapter.source_containing(raw, 0x401010, infer_base=False)
    assert (source.read_address, rva) == (0x400000, 0x1010)
    assert source.base_origin == adapter.BASE_PENDING and calls == []
    settled = adapter.address_source(raw, 0x400000)
    assert settled.base_origin != adapter.BASE_PENDING and len(calls) == 1


def _two_images():
    first, _ = _relocated_image()
    second, _ = _relocated_image()
    return bn.FakeBinaryView(
        [(0x10000, first.bytes()), (0x400000, second.bytes())], view_type="Raw",
        file=bn.FakeFileMetadata("d.bndb", "d.bin"),
    )


def test_the_search_for_the_image_below_an_address_is_cancellable():
    raw = _two_images()
    with pytest.raises(Cancelled):
        adapter.source_containing(raw, 0x401010, infer_base=False, is_cancelled=lambda: True)
    polls = []
    source, rva = adapter.source_containing(raw, 0x401010, infer_base=False, is_cancelled=lambda: polls.append(1) and False)
    assert (source.read_address, rva) == (0x400000, 0x1010) and polls


@pytest.mark.parametrize("command", ["rebuild", "scan"])
def test_commands_on_an_address_search_for_its_image_behind_a_progress_dialog(monkeypatch, command):
    raw = _two_images()
    plugin._register_settings()
    searches = []
    real = adapter.source_containing

    def recording(*args, **kwargs):
        searches.append(kwargs.get("is_cancelled"))
        return real(*args, **kwargs)

    monkeypatch.setattr(adapter, "source_containing", recording)
    started = []
    monkeypatch.setattr(plugin, "_start", lambda bv, title, work: started.append(title))
    monkeypatch.setattr(plugin, "_start_rebuild", lambda bv, title, source, **kwargs: started.append(title))

    def run():
        if command == "rebuild":
            plugin.rebuild_with_oep_here(raw, 0x401010)
        else:
            plugin.scan_selection_command(raw, 0x401010, 16)

    run()
    assert len(searches) == 1 and searches[0] is not None  # cancellable, not on the main thread
    assert len(bn.progress_dialogs) == 1 and len(started) == 1
    bn.progress_cancelled = True
    errors = len(_errors())
    run()
    assert len(started) == 1 and len(_errors()) == errors  # a cancelled search starts nothing and is no error
