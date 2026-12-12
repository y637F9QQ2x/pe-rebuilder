"""Plugin commands for modules that are not the view's own: entry points,
scans, overrides, load bases of images mapped by hand, and Set Module Base."""

from __future__ import annotations

import json
import struct

import binaryninja as bn
import pytest
from binaryninja import debugger

from _images import Image
from _scenario import make_process
from pe_rebuilder import bn_adapter as adapter
from pe_rebuilder import plugin
from pe_rebuilder.core.constants import DIR_BASERELOC
from pe_rebuilder.core.import_builder import parse_imports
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


def _header(path):
    with open(path, "rb") as handle:
        return parse_pe_header(handle.read())


def _choices():
    return [args for name, args in bn.interaction_calls if name == "get_choice_input"]


# ------------------------------------------------------------ entry points


def test_entry_point_here_in_another_module(live, tmp_path):
    process, view = live
    user32 = process.dlls["USER32.dll"][1]
    output = tmp_path / "user32.dll"
    bn.queue_answers("get_save_filename_input", str(output))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)  # USER32 imports nothing
    plugin.rebuild_with_oep_here(view, user32 + 0x1010)
    assert _header(output).entry_point == 0x1010 and _header(output).image_base == user32
    save = [args for name, args in bn.interaction_calls if name == "get_save_filename_input"][-1]
    assert save[2] == "USER32_rebuilt.dll"
    assert bn.reports[-1]["title"] == "PE Rebuilder: Rebuild Module"
    assert "picked with Rebuild PE with Entry Point Here" in bn.reports[-1]["contents"]
    assert "oep_rva" not in adapter.load_state(view)  # remembered only for the view's own module
    plugin.rebuild_with_oep_here(view, 0x10)  # nowhere
    assert "is outside the module image" in bn.log.find("error")[-1]


def test_rebuild_module_entry_point_choices(live, tmp_path):
    process, view = live
    user32 = process.dlls["USER32.dll"][1]
    debugger.attach(view, modules=_modules(process), ip=user32 + 0x1000)
    index = [module.name for module in adapter.debugger_modules(debugger.DebuggerController(view))].index("USER32.dll")
    output = tmp_path / "ip.dll"
    bn.queue_answers("get_choice_input", index, 1)  # USER32, the debugger's IP
    bn.queue_answers("get_save_filename_input", str(output))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.rebuild_module_command(view)
    labels = _choices()[-1][2]
    assert labels[0].startswith("AddressOfEntryPoint in its headers") and labels[-1] == "Another address..."
    assert labels[1] == f"The debugger's instruction pointer {user32 + 0x1000:#x} (RVA 0x1000)"
    assert _header(output).entry_point == 0x1000
    assert "the debugger's current instruction pointer" in bn.reports[-1]["contents"]
    chosen = tmp_path / "chosen.dll"
    bn.queue_answers("get_choice_input", index, 2)  # another address
    bn.queue_answers("get_address_input", user32 + 0x1008)
    bn.queue_answers("get_save_filename_input", str(chosen))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.rebuild_module_command(view)
    assert _header(chosen).entry_point == 0x1008
    assert "an address given when the command was run" in bn.reports[-1]["contents"]
    bn.queue_answers("get_choice_input", index, 2)
    bn.queue_answers("get_address_input", user32 - 1)
    plugin.rebuild_module_command(view)
    assert "is outside USER32.dll" in bn.log.find("error")[-1]
    errors = len(bn.log.find("error"))
    bn.queue_answers("get_choice_input", index, 2)
    plugin.rebuild_module_command(view)  # the address prompt is cancelled
    bn.queue_answers("get_choice_input", index)
    plugin.rebuild_module_command(view)  # the entry point prompt is cancelled
    assert len(bn.log.find("error")) == errors


def _manually_relocated(loaded_at: int) -> bytes:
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


def test_a_raw_dumps_load_base_is_inferred_in_the_background(tmp_path, monkeypatch):
    """The command callbacks do not read the whole image to infer the load
    base of a Raw dump (image_source(..., infer_base=False)); the rebuild does
    it in its background task, and the result is the same."""
    plugin._register_settings()
    loaded_at = 0x7FF6_1230_0000
    raw = bn.FakeBinaryView([(0, _manually_relocated(loaded_at))], view_type="Raw",
                            file=bn.FakeFileMetadata("d.bndb", "d.bin"))
    adapter.store_text(raw, adapter.MODULE_MAP_KEY, json.dumps(
        {"format": "pe-rebuilder-module-map", "version": 1,
         "modules": [{"name": "k.dll", "base": "0x7ffa00000000", "exports": {"0x7ffa00001000": "F"}}]}
    ))
    calls = []
    original = adapter.image_source

    def spy(bv, **kwargs):
        calls.append(kwargs)
        return original(bv, **kwargs)

    monkeypatch.setattr(adapter, "image_source", spy)
    pending = original(raw, infer_base=False)
    assert pending.load_base == 0x140000000 and pending.base_origin == adapter.BASE_PENDING
    output = tmp_path / "dump.exe"
    bn.queue_answers("get_save_filename_input", str(output))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)  # it imports nothing: write anyway
    plugin.rebuild_command(raw)
    assert calls and all(call.get("infer_base") is False for call in calls)
    assert _header(output).image_base == loaded_at
    assert _header(output).directory(DIR_BASERELOC).is_present  # kept: they describe the image at that base
    contents = bn.reports[-1]["contents"]
    assert "Load base: inferred from its relocated pointers (its headers say ImageBase 0x140000000)" in contents
    assert f"the image seems to be loaded at {loaded_at:#x}" in contents
    plugin.scan_command(raw)
    assert bn.reports[-1]["title"] == f"PE Rebuilder: IAT of the module at {loaded_at:#x}"
    assert all(call.get("infer_base") is False for call in calls)


def test_rebuild_at_address_offline_asks_for_the_load_base(tmp_path):
    plugin._register_settings()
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
    raw = bn.FakeBinaryView([(0x10000, image.bytes())], view_type="Raw", file=bn.FakeFileMetadata("d.bndb", "d.bin"))
    output = tmp_path / "mapped.exe"
    bn.queue_answers("get_address_input", 0x10000)
    bn.queue_answers("get_choice_input", 0, 0)  # where the pointers point; the header's entry point
    bn.queue_answers("get_save_filename_input", str(output))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)  # it imports nothing: write anyway
    adapter.store_text(raw, adapter.MODULE_MAP_KEY, json.dumps(
        {"format": "pe-rebuilder-module-map", "version": 1, "modules": [{"name": "k.dll", "base": 1, "exports": {}}]}
    ))
    plugin.rebuild_at_address_command(raw)
    labels = _choices()[0][2]
    assert labels == [
        f"{loaded_at:#x} (where its relocated pointers point)",
        "0x140000000 (the ImageBase in its headers)",
        "Another address...",
    ]
    assert _header(output).image_base == loaded_at
    assert _header(output).directory(DIR_BASERELOC).is_present  # kept: they describe the image at that base
    assert "Load base: inferred from its relocated pointers" in bn.reports[-1]["contents"]
    other = tmp_path / "other.exe"
    bn.queue_answers("get_address_input", 0x10000, 0x20000000)
    bn.queue_answers("get_choice_input", 2, 0)  # another address
    bn.queue_answers("get_save_filename_input", str(other))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.rebuild_at_address_command(raw)
    assert _header(other).image_base == 0x20000000
    assert "the image seems to be loaded at" in bn.reports[-1]["contents"]  # the core says it is wrong
    header_base = tmp_path / "header.exe"
    bn.queue_answers("get_address_input", 0x10000)
    bn.queue_answers("get_choice_input", 1, 0)  # the ImageBase in its headers
    bn.queue_answers("get_save_filename_input", str(header_base))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.rebuild_at_address_command(raw)
    assert _header(header_base).image_base == 0x140000000
    errors = len(bn.log.find("error"))
    bn.queue_answers("get_address_input", 0x10000)
    plugin.rebuild_at_address_command(raw)  # the load base prompt is cancelled
    bn.queue_answers("get_address_input", 0x10000)
    bn.queue_answers("get_choice_input", 2)
    plugin.rebuild_at_address_command(raw)  # the address of another load base is cancelled
    assert len(bn.log.find("error")) == errors


# ------------------------------------------------------------------- scans


def test_scan_module_iat(live):
    process, view = live
    names = [module.name for module in adapter.debugger_modules(debugger.DebuggerController(view))]
    bn.queue_answers("get_choice_input", names.index("KERNEL32.dll"))
    plugin.scan_module_command(view)
    kernel = process.dlls["KERNEL32.dll"][1]
    assert bn.reports[-1]["title"] == f"PE Rebuilder: IAT of KERNEL32.dll at {kernel:#x}"
    assert adapter.last_scan_module(view) == "KERNEL32.dll"
    bn.queue_answers("get_choice_input", names.index("packed.exe"))
    plugin.scan_module_command(view)  # the view's own module: a scan like Scan IAT
    assert bn.reports[-1]["title"] == f"PE Rebuilder: IAT of the module at {process.main_base:#x}"
    assert "5 IAT slots" in bn.reports[-1]["contents"] and adapter.last_scan_module(view) == ""
    plugin.scan_module_command(view)  # cancelled
    debugger.attach(view, modules=[])
    plugin.scan_module_command(view)
    assert "reports no modules" in bn.log.find("error")[-1]
    debugger.reset()
    plugin.scan_module_command(view)
    assert "not connected" in bn.log.find("error")[-1]


def test_scan_iat_at_address_and_in_a_selection_of_another_module(live):
    process = make_process()
    manual = 0x7FF7_0000_0000
    view = bn.FakeBinaryView(process.regions() + [(manual, process.image)], file=bn.FakeFileMetadata("x.bndb", MAIN_PATH))
    debugger.attach(view, modules=_modules(process))
    bn.queue_answers("get_address_input", manual)
    plugin.scan_at_address_command(view)
    assert bn.reports[-1]["title"] == f"PE Rebuilder: IAT of image_{manual:x} at {manual:#x}"
    assert "5 IAT slots" in bn.reports[-1]["contents"]
    first = min(process.expected)
    plugin.scan_selection_command(view, manual + first, 16)  # a selection inside the image mapped by hand
    assert bn.reports[-1]["title"] == f"PE Rebuilder: IAT of image_{manual:x} at {manual:#x}"
    assert "2 IAT slots in 1 run" in bn.reports[-1]["contents"]
    assert f"[{manual + first:#x}](binaryninja://?expr={manual + first:#x})" in bn.reports[-1]["contents"]
    assert adapter.last_scan_module(view) == f"image_{manual:x}"
    plugin.scan_selection_command(view, 0x10, 16)
    assert "is outside the module image" in bn.log.find("error")[-1]


def test_overrides_for_an_unpacked_dll_round_trip(live, tmp_path):
    process = make_process()
    manual = 0x7FF7_0000_0000
    view = bn.FakeBinaryView(process.regions() + [(manual, process.image)], file=bn.FakeFileMetadata("x.bndb", MAIN_PATH))
    debugger.attach(view, modules=_modules(process))
    slots = sorted(process.expected)
    plugin.scan_selection_command(view, manual + slots[0], 16)
    template = tmp_path / "overrides.json"
    bn.queue_answers("get_save_filename_input", str(template))
    plugin.save_overrides_command(view)
    save = [args for name, args in bn.interaction_calls if name == "get_save_filename_input"][-1]
    assert save[2] == f"image_{manual:x}_import_overrides.json"
    assert f"of image_{manual:x}" in bn.message_boxes[-1]["text"]
    document = json.loads(template.read_text(encoding="utf-8"))
    assert document["module"] == f"image_{manual:x}" and document["version"] == 2
    document["mode"] = "merge"
    document["slots"] = {f"{slots[0]:#x}": "drop"}
    template.write_text(json.dumps(document), encoding="utf-8")
    bn.queue_answers("get_open_filename_input", str(template))
    plugin.load_overrides_command(view)
    assert f"they are for image_{manual:x}" in bn.message_boxes[-1]["text"]
    assert plugin._has_overrides(view) is True and adapter.stored_overrides(view) is None
    output = tmp_path / "manual.exe"
    bn.queue_answers("get_address_input", manual)
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_save_filename_input", str(output))
    plugin.rebuild_at_address_command(view)
    with open(output, "rb") as handle:
        imported = {entry.rva for entry in parse_imports(handle.read())}
    assert slots[0] not in imported and len(imported) == len(slots) - 1
    own = tmp_path / "own.exe"
    bn.queue_answers("get_save_filename_input", str(own))
    plugin.rebuild_command(view)  # the view's own module is not affected
    with open(own, "rb") as handle:
        assert len(parse_imports(handle.read())) == len(slots)
    plugin.clear_overrides_command(view)
    assert f"(also those for image_{manual:x})" in bn.message_boxes[-1]["text"] and plugin._has_overrides(view) is False


# ---------------------------------------------------------- Set Module Base


def test_set_module_base_to_another_module(live, tmp_path):
    process, view = live
    data_view = bn.FakeBinaryView(process.regions())
    debugger.attach(view, modules=_modules(process), data=data_view)
    kernel = process.dlls["KERNEL32.dll"][1]
    bn.queue_answers("get_address_input", kernel)
    plugin.set_base_command(view)
    prompt = [args for name, args in bn.interaction_calls if name == "get_address_input"][-1][0]
    assert "a module other than this view's own is rebuilt without this view's file" in prompt
    assert "KERNEL32.dll is loaded there, which is not this view's module" in bn.message_boxes[-1]["text"]
    plugin.annotate_command(view)  # KERNEL32's own IAT is scanned, not packed.exe's
    assert bn.message_boxes[-1]["text"].startswith("No IAT slots were found, so nothing was named.")
    output = tmp_path / "k.dll"
    bn.queue_answers("get_save_filename_input", str(output))
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    plugin.rebuild_command(view)
    assert _header(output).image_base == kernel
    assert "which is not this view's module" in bn.reports[-1]["contents"]
    assert bn.reports[-1]["view"] is data_view  # its addresses are those of the process, not of this view
    plugin.scan_command(view)
    report = bn.reports[-1]
    assert report["view"] is data_view and report["title"] == f"PE Rebuilder: IAT of KERNEL32.dll at {kernel:#x}"
    assert plugin._report_target(view, adapter.ImageSource(None, 0, 0, kind="module")) == (view, None, None)
    bn.queue_answers("get_address_input", process.main_base)
    plugin.set_base_command(view)
    assert "not this view's module" not in bn.message_boxes[-1]["text"]
