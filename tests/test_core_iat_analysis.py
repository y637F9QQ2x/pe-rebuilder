"""Which IAT slots go into the rebuilt import directory."""

from __future__ import annotations

import os
import struct
import time

import pytest

from _images import Image, add_delay_import, rip_disp
from _scenario import make_process
from pe_rebuilder.core.errors import Cancelled, ScanError
from pe_rebuilder.core.iat_analysis import DELAY_IMPORT, DELAY_KEEP, AnalysisOptions, IATAnalysis, analyze_iat
from pe_rebuilder.core.iat_scan import find_iat_runs
from pe_rebuilder.core.overrides import ImportOverrides
from pe_rebuilder.core.pe_parser import parse_pe_header


def _found(analysis):
    return {entry.rva: (entry.module, entry.name) for entry in analysis.entries}


def _analyze(image, exports, base, **kwargs):
    data = bytes(image)
    return analyze_iat(data, parse_pe_header(data), exports, base, **kwargs)


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_a_plain_scan(pe32_plus):
    process = make_process(pe32_plus=pe32_plus)
    analysis = _analyze(process.image, process.module_exports(), process.main_base)
    assert _found(analysis) == process.expected
    assert {entry.source for entry in analysis.entries} == {"scan"}
    assert analysis.notes == () and analysis.rejected == () and analysis.unresolved == ()
    assert (analysis.export_modules, analysis.export_count) == (3, 9)
    assert len(analysis.runs) == 1 and analysis.patches == ()


def test_isolated_hits_need_a_code_reference():
    process = make_process()
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    data = next(section.vaddr for section in header.sections if section.name == ".data")
    text = next(section.vaddr for section in header.sections if section.name == ".text")
    lone = data + 0x20
    struct.pack_into("<Q", image, lone, process.addresses[("KERNEL32.dll", "GetTickCount")])
    analysis = _analyze(image, process.module_exports(), process.main_base)
    assert lone not in _found(analysis)
    (rejected,) = analysis.rejected
    assert rejected.rva == lone and rejected.display_name == "KERNEL32.dll!GetTickCount"
    assert "no call, jmp or mov reads" in rejected.reason
    relaxed = _analyze(image, process.module_exports(), process.main_base, options=AnalysisOptions(require_code_refs=False))
    assert _found(relaxed)[lone] == ("KERNEL32.dll", "GetTickCount")
    image[text + 0x10 : text + 0x16] = b"\xFF\x15" + rip_disp(text + 0x16, lone)  # call [lone]
    referenced = _analyze(image, process.module_exports(), process.main_base)
    assert _found(referenced)[lone] == ("KERNEL32.dll", "GetTickCount") and referenced.rejected == ()


def test_the_import_directory_names_hooked_slots():
    process = make_process(wipe_imports=False)
    image = bytearray(process.image)
    close = next(rva for rva, key in process.expected.items() if key[1] == "CloseHandle")
    create = next(rva for rva, key in process.expected.items() if key[1] == "CreateFileW")
    struct.pack_into("<Q", image, close, process.addresses[("ntdll.dll", "NtClose")])  # hooked to another export
    struct.pack_into("<Q", image, create, 0x7FF7_DEAD_0000)  # hooked to unknown code
    analysis = _analyze(image, process.module_exports(), process.main_base)
    assert _found(analysis) == process.expected
    assert analysis.entries[0].source == "directory" and analysis.unresolved == ()
    (disagreement,) = analysis.disagreements
    assert disagreement.rva == close and disagreement.directory == "KERNEL32.dll!CloseHandle"
    assert disagreement.scan == "ntdll.dll!NtClose"
    assert any("another function than the in-memory import directory" in note for note in analysis.notes)
    assert set(analysis.directory_used) == {"KERNEL32.dll", "USER32.dll"}
    off = _analyze(image, process.module_exports(), process.main_base, options=AnalysisOptions(use_import_directory=False))
    assert off.directory.present is False and close in _found(off) and _found(off)[close][1] == "NtClose"


def test_a_hook_does_not_make_its_forwarded_neighbour_a_disagreement():
    process = make_process(wipe_imports=False)
    image = bytearray(process.image)
    create = next(rva for rva, key in process.expected.items() if key[1] == "CreateFileW")
    # The hooked slot now looks like ntdll, so its neighbour HeapAlloc (forwarded to
    # ntdll!RtlAllocateHeap) is attributed to ntdll by the scan - but its address is
    # still exported as HeapAlloc, so the directory is not a decoy.
    struct.pack_into("<Q", image, create, process.addresses[("ntdll.dll", "NtClose")])
    analysis = _analyze(image, process.module_exports(), process.main_base)
    assert _found(analysis) == process.expected and analysis.directory_ignored == ()
    assert [item.rva for item in analysis.disagreements] == [create]


def test_a_decoy_import_directory_is_ignored():
    process = make_process(wipe_imports=False)
    image = bytearray(process.image)
    kernel = sorted(rva for rva, key in process.expected.items() if key[0] == "KERNEL32.dll")
    names = [process.expected[rva][1] for rva in kernel]
    for rva, name in zip(kernel, names[1:] + names[:1]):  # every slot holds another KERNEL32 function
        struct.pack_into("<Q", image, rva, process.addresses[("KERNEL32.dll", name)])
    analysis = _analyze(image, process.module_exports(), process.main_base)
    assert analysis.directory_ignored == ("KERNEL32.dll",)
    assert [_found(analysis)[rva][1] for rva in kernel] == names[1:] + names[:1]  # the scan was followed
    assert any("were ignored" in note for note in analysis.notes)


def test_the_import_directory_alone_without_exports():
    process = make_process(wipe_imports=False)
    analysis = _analyze(process.image, None, process.main_base)
    assert _found(analysis) == process.expected and analysis.export_count == 0
    assert all(entry.hint == 0 and entry.source == "directory" for entry in analysis.entries)
    assert _analyze(make_process().image, None, make_process().main_base).entries == ()


def test_directory_problems_are_noted():
    process = make_process(wipe_imports=False)
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    directory = header.directory(1).rva
    struct.pack_into("<I", image, directory + 12, 0x7FFF0000)  # the first descriptor's DLL name
    analysis = _analyze(image, process.module_exports(), process.main_base)
    assert _found(analysis) == process.expected  # the scan still finds the slots
    assert any("problem(s) in the in-memory import directory" in note for note in analysis.notes)


def test_stubs_inside_the_image_are_traced():
    process = make_process(pe32_plus=False)
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    data = next(section.vaddr for section in header.sections if section.name == ".data")
    create = next(rva for rva, key in process.expected.items() if key[1] == "CreateFileW")
    stub = process.main_base + data + 0x100
    target = process.addresses[("KERNEL32.dll", "CreateFileW")]
    image[data + 0x100 : data + 0x105] = b"\xE9" + struct.pack("<i", target - (stub + 5))
    struct.pack_into("<I", image, create, stub)
    analysis = _analyze(image, process.module_exports(), process.main_base)
    assert _found(analysis) == process.expected
    traced = [entry for entry in analysis.entries if entry.source == "traced"]
    assert [(entry.rva, entry.address) for entry in traced] == [(create, stub)]
    assert analysis.scan.traced == [(create, stub, target)]
    untraced = _analyze(image, process.module_exports(), process.main_base, options=AnalysisOptions(trace_stubs=False))
    assert create not in _found(untraced) and untraced.scan.traced == []


def test_redirected_slots_inside_a_run_are_unresolved_without_tracing():
    process = make_process(pe32_plus=False)
    image = bytearray(process.image)
    heap = next(rva for rva, key in process.expected.items() if key[1] == "HeapAlloc")  # the middle of the run
    struct.pack_into("<I", image, heap, process.main_base + 0x1010)
    analysis = _analyze(image, process.module_exports(), process.main_base, options=AnalysisOptions(trace_stubs=False))
    assert analysis.unresolved == ((heap, process.main_base + 0x1010),)
    assert any("match no export" in note for note in analysis.notes)


class PrivateMemory:
    """Redirection stubs (``jmp [rip+0]; dq target``) in memory outside the image."""

    def __init__(self, start, targets):
        self.start = start
        self.code = b"".join(b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", target) + bytes(2) for target in targets)

    def stub(self, index):
        return self.start + 16 * index

    def __call__(self, address, size):
        offset = address - self.start
        if 0 <= offset < len(self.code):
            return self.code[offset : offset + size]
        return None


def _redirected(process, slots):
    image = bytearray(process.image)
    memory = PrivateMemory(0x7FF7_1000_0000, [process.addresses[process.expected[rva]] for rva in slots])
    for index, rva in enumerate(slots):
        struct.pack_into("<Q", image, rva, memory.stub(index))
    return image, memory


def test_stubs_in_private_memory_next_to_a_run():
    process = make_process()
    users = sorted(rva for rva, key in process.expected.items() if key[0] == "USER32.dll")
    image, memory = _redirected(process, users)
    analysis = _analyze(image, process.module_exports(), process.main_base, memory_reader=memory)
    assert _found(analysis) == process.expected
    assert {entry.rva for entry in analysis.traced} == set(users)
    without_reader = _analyze(image, process.module_exports(), process.main_base)
    assert set(users).isdisjoint(_found(without_reader))


def test_a_fully_redirected_iat_is_found_through_private_ranges_or_the_iat_directory():
    process = make_process()
    slots = sorted(process.expected)
    image, memory = _redirected(process, slots)
    nothing = _analyze(image, process.module_exports(), process.main_base, memory_reader=memory)
    assert nothing.entries == ()
    private = [(memory.start, memory.start + 0x1000)]
    traced = _analyze(image, process.module_exports(), process.main_base, memory_reader=memory, private_ranges=private)
    assert _found(traced) == process.expected and len(traced.traced) == len(slots)
    header = parse_pe_header(bytes(image))
    optional = header.optional_header_offset
    struct.pack_into("<II", image, optional + 112 + 12 * 8, slots[0], slots[-1] + 8 - slots[0])  # IAT directory
    seeded = _analyze(image, process.module_exports(), process.main_base, memory_reader=memory)
    assert _found(seeded) == process.expected and seeded.iat_directory == (slots[0], slots[-1] + 8)


def test_tracing_is_bounded(monkeypatch):
    from pe_rebuilder.core import iat_scan

    monkeypatch.setattr(iat_scan, "MAX_TRACE_CANDIDATES", 1)
    process = make_process()
    slots = sorted(process.expected)
    image, memory = _redirected(process, slots)
    private = [(memory.start, memory.start + 0x1000)]

    def limited(*args, **kwargs):
        kwargs["trace_limit"] = 1
        return original(*args, **kwargs)

    from pe_rebuilder.core import iat_analysis

    original = iat_analysis.find_iat_runs
    monkeypatch.setattr(iat_analysis, "find_iat_runs", limited)
    analysis = _analyze(image, process.module_exports(), process.main_base, memory_reader=memory, private_ranges=private)
    assert analysis.scan.trace_limited and any("stub tracing stopped" in note for note in analysis.notes)
    # The one traced slot seeds a run; its neighbours are traced without the limit.
    assert _found(analysis) == process.expected


def _delay_scenario(*, with_thunks=True, bound=True, unload=False):
    image = Image()
    rdata, data, text = image.rva[".rdata"], image.rva[".data"], image.rva[".text"]
    functions = ["WinHttpOpen", "WinHttpConnect", "WinHttpClose"]
    slots = add_delay_import(
        image,
        descriptor=rdata,
        dll="WINHTTP.dll",
        functions=functions,
        iat=data,
        names_table=rdata + 0x100,
        strings=rdata + 0x200,
        module_handle=data + 0x80,
        unload_iat=rdata + 0x180 if unload else 0,
    )
    exports = {"WINHTTP.dll": {0x7FFA_5000_1000 + 0x10 * index: name for index, name in enumerate(functions)}}
    thunks = []
    for index, slot in enumerate(slots):
        position = text + 0x40 + 12 * index
        thunks.append(position)
        if with_thunks:
            image.write(position, b"\x48\x8D\x05" + rip_disp(position + 7, slot) + b"\xE9" + bytes(4))
        if unload:
            image.pointer(rdata + 0x180 + 8 * index, image.base + position)
        image.pointer(slot, 0x7FFA_5000_1000 + 0x10 * index if bound else image.base + position)
    image.pointer(data + 0x80, 0x7FFA_5000_0000)  # the module handle the helper stored
    return image, exports, slots, thunks


def test_bound_delay_imports_are_reset_to_their_thunks():
    image, exports, slots, thunks = _delay_scenario()
    analysis = _analyze(image.bytes(), exports, image.base)
    assert analysis.entries == () and analysis.unresolved == () and analysis.rejected == ()
    (outcome,) = analysis.delay
    assert (outcome.module, outcome.action, outcome.bound, outcome.slots) == ("WINHTTP.dll", "delayed", 3, 3)
    patches = dict(analysis.patches)
    for slot, thunk in zip(slots, thunks):
        assert patches[slot] == struct.pack("<Q", image.base + thunk)
    assert patches[image.rva[".data"] + 0x80] == bytes(8)  # the module handle is cleared
    assert analysis.delay_ranges == ((slots[0], slots[-1] + 8),)


def test_the_unload_iat_restores_delay_slots():
    image, exports, slots, thunks = _delay_scenario(with_thunks=False, unload=True)
    analysis = _analyze(image.bytes(), exports, image.base)
    assert analysis.delay[0].action == "delayed"
    assert dict(analysis.patches)[slots[1]] == struct.pack("<Q", image.base + thunks[1])


def test_delay_imports_without_thunks_are_imported_normally():
    image, exports, slots, _ = _delay_scenario(with_thunks=False)
    analysis = _analyze(image.bytes(), exports, image.base)
    assert analysis.delay[0].action == "imported" and "no delay-load thunk" in analysis.delay[0].detail
    assert [(entry.rva, entry.name, entry.source) for entry in analysis.entries] == [
        (slots[0], "WinHttpOpen", "delay"), (slots[1], "WinHttpConnect", "delay"), (slots[2], "WinHttpClose", "delay"),
    ]
    assert any("is imported normally" in note for note in analysis.notes)


def test_unbound_delay_imports_and_import_mode():
    image, exports, slots, _ = _delay_scenario(bound=False)
    analysis = _analyze(image.bytes(), exports, image.base)
    assert analysis.delay[0].action == "delayed" and "not bound yet" in analysis.delay[0].detail
    assert analysis.patches == () and analysis.unresolved == ()
    image, exports, slots, _ = _delay_scenario()
    imported = _analyze(image.bytes(), exports, image.base, options=AnalysisOptions(delay_imports=DELAY_IMPORT))
    assert [entry.rva for entry in imported.entries] == slots and imported.patches == ()
    assert imported.delay[0].action == "imported"


def _large_delay_image(count):
    """A PE32 image with one delay-load descriptor of ``count`` ordinal
    imports whose IAT slots are all bound to an address outside the image
    (0x10), with no unload IAT and no thunks to reset them to."""
    image = Image(pe32_plus=False, rdata=count * 4 + 0x1000, data=count * 4 + 0x1000)
    rdata, data = image.rva[".rdata"], image.rva[".data"]
    slots = add_delay_import(
        image, descriptor=rdata, dll="BIG.dll", functions=[f"#{index % 0xFFFF + 1}" for index in range(count)],
        iat=data, names_table=rdata + 0x100, strings=rdata + 0x80,
    )
    for slot in slots:
        image.pointer(slot, 0x10)
    return image, slots


@pytest.mark.parametrize("mode", [DELAY_KEEP, DELAY_IMPORT])
def test_a_large_bound_delay_descriptor_is_analysed_in_linear_time(mode):
    from pe_rebuilder.core.directories import read_delay_directory

    count = 0xFFFF  # the most one descriptor can hold (MAX_IMPORT_ENTRIES counts the terminator's check)
    image, slots = _large_delay_image(count)
    data = image.bytes()
    header = parse_pe_header(data)
    started = time.process_time()
    analysis = analyze_iat(data, header, None, image.base, options=AnalysisOptions(delay_imports=mode))
    # A coarse algorithmic bound in CPU time: the quadratic version needed about 5 minutes.
    if os.environ.get("PE_REBUILDER_PERF"):
        assert time.process_time() - started < 30
    assert [entry.rva for entry in analysis.entries] == slots
    (outcome,) = analysis.delay
    assert (outcome.action, outcome.slots, outcome.bound) == ("imported", count, count)
    if mode == DELAY_KEEP:
        assert any("is imported normally" in note for note in analysis.notes)
    over, _ = _large_delay_image(count + 1)
    descriptors, problems = read_delay_directory(over.bytes(), parse_pe_header(over.bytes()), over.base)
    assert descriptors == () and "more than 65536 delay-loaded functions" in problems[0]


def test_delay_slot_lists_are_built_per_descriptor_not_per_slot(monkeypatch):
    from pe_rebuilder.core.directories import DelayDescriptor

    image, slots = _large_delay_image(512)
    data = image.bytes()
    builds = []
    original = DelayDescriptor.slots

    def counted(self):
        builds.append(self.module)
        return original.fget(self)

    monkeypatch.setattr(DelayDescriptor, "slots", property(counted))
    for mode in (DELAY_KEEP, DELAY_IMPORT):
        builds.clear()
        analysis = _analyze(data, None, image.base, options=AnalysisOptions(delay_imports=mode))
        assert [entry.rva for entry in analysis.entries] == slots
        assert len(builds) <= 8  # a few per descriptor; once per bound slot (512) before


def test_delay_analysis_polls_cancellation():
    image, _ = _large_delay_image(16)
    data = image.bytes()
    header = parse_pe_header(data)
    for mode in (DELAY_IMPORT, DELAY_KEEP):
        options = AnalysisOptions(delay_imports=mode)
        with pytest.raises(Cancelled):
            analyze_iat(data, header, None, image.base, options=options, is_cancelled=lambda: True)
        assert analyze_iat(data, header, None, image.base, options=options, is_cancelled=lambda: False) == analyze_iat(
            data, header, None, image.base, options=options
        )


def test_overrides():
    process = make_process()
    slots = sorted(process.expected)
    merge = ImportOverrides("merge", {slots[0]: ("kernel32.dll", "#99"), slots[1]: None})
    analysis = _analyze(process.image, process.module_exports(), process.main_base, overrides=merge)
    found = _found(analysis)
    assert found[slots[0]] == ("kernel32.dll", "#99") and slots[1] not in found and len(found) == len(slots) - 1
    assert analysis.overrides_applied == 2
    dropped = next(slot for slot in analysis.rejected if slot.rva == slots[1])
    assert "dropped by the import override" in dropped.reason and dropped.module == process.expected[slots[1]][0]
    replace = ImportOverrides("replace", {slots[2]: ("a.dll", "Only"), 0x10: None})
    only = _analyze(process.image, process.module_exports(), process.main_base, overrides=replace)
    assert _found(only) == {slots[2]: ("a.dll", "Only")} and only.entries[0].source == "override"


def test_overrides_take_hints_from_the_export_index_and_clear_rejections():
    from pe_rebuilder.core.exports import ExportIndex

    process = make_process()
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    lone = next(section.vaddr for section in header.sections if section.name == ".data") + 0x20
    struct.pack_into("<Q", image, lone, process.addresses[("KERNEL32.dll", "GetTickCount")])
    index = ExportIndex(exports=process.module_exports(), hints={"KERNEL32.dll": {"GetTickCount": 0x2A}})
    overrides = ImportOverrides("merge", {lone: ("kernel32.dll", "GetTickCount")})
    analysis = _analyze(image, index, process.main_base, overrides=overrides)
    entry = next(entry for entry in analysis.entries if entry.rva == lone)
    assert entry.source == "override" and entry.hint == 0x2A
    assert all(slot.rva != lone for slot in analysis.rejected)  # no longer listed as rejected
    unknown = _analyze(image, index, process.main_base, overrides=ImportOverrides("merge", {lone: ("x.dll", "F")}))
    assert next(entry for entry in unknown.entries if entry.rva == lone).hint == 0
    plain = _analyze(image, process.module_exports(), process.main_base, overrides=overrides)
    assert next(entry for entry in plain.entries if entry.rva == lone).hint == 0


def test_slots_the_loader_could_not_fill_are_rejected():
    process = make_process()
    image = bytearray(process.image)
    header = parse_pe_header(process.image)
    text = next(section.vaddr for section in header.sections if section.name == ".text")
    for index, name in enumerate(("CreateFileW", "CloseHandle")):  # a run of two inside the code section
        struct.pack_into("<Q", image, text + 0x40 + 8 * index, process.addresses[("KERNEL32.dll", name)])
    overrides = ImportOverrides("merge", {0x10: ("a.dll", "InHeaders"), sorted(process.expected)[0] + 4: ("a.dll", "Odd")})
    exports = dict(process.module_exports())
    exports["bad/name.dll"] = {0x7FFC_0000_1000: "Bad"}
    lone = next(section.vaddr for section in header.sections if section.name == ".data") + 0x30
    struct.pack_into("<Q", image, lone, 0x7FFC_0000_1000)
    analysis = _analyze(image, exports, process.main_base, overrides=overrides, options=AnalysisOptions(require_code_refs=False))
    reasons = {slot.rva: slot.reason for slot in analysis.rejected}
    assert "code section '.text'" in reasons[text + 0x40] and "code section '.text'" in reasons[text + 0x48]
    assert "not inside a section" in reasons[0x10]
    assert "misaligned" in reasons[sorted(process.expected)[0] + 4]
    assert "cannot be written" in reasons[lone]
    assert _found(analysis) == process.expected
    assert any("could not be imported where they are" in note for note in analysis.notes)


def test_a_manual_range_limits_and_trusts():
    process = make_process()
    slots = sorted(process.expected)
    analysis = _analyze(
        process.image, process.module_exports(), process.main_base, options=AnalysisOptions(ranges=((slots[0], slots[0] + 8),))
    )
    assert list(_found(analysis)) == [slots[0]] and analysis.ranges == ((slots[0], slots[0] + 8),)
    outside = _analyze(process.image, process.module_exports(), process.main_base, options=AnalysisOptions(ranges=((-5, 0),)))
    assert outside.entries == () and outside.ranges == ()


@pytest.mark.parametrize(
    "options",
    [
        AnalysisOptions(delay_imports="sometimes"),
        AnalysisOptions(trace_hops=0),
        AnalysisOptions(trace_hops=99),
        AnalysisOptions(ranges=((1,),)),  # type: ignore[arg-type]
        "fast",
    ],
)
def test_invalid_options(options):
    process = make_process()
    with pytest.raises(ScanError):
        _analyze(process.image, process.module_exports(), process.main_base, options=options)


def test_invalid_exports_and_the_bare_scan_view():
    process = make_process()
    with pytest.raises(ScanError):
        _analyze(process.image, ["no"], process.main_base)  # type: ignore[arg-type]
    scan = find_iat_runs(process.image, process.module_exports(), process.main_base)
    bare = IATAnalysis.from_scan(scan)
    assert bare.entries == tuple(scan.entries) and bare.runs == scan.runs and bare.traced == []


def test_an_alias_named_by_the_import_directory_is_no_disagreement():
    """The import directory may name a function by another of its names; that
    is the same function, not a hook."""
    from pe_rebuilder.core.exports import ModuleExports, build_export_index

    process = make_process(wipe_imports=False)
    create = process.addresses[("KERNEL32.dll", "CreateFileW")]
    modules = []
    for dll, table in process.module_exports().items():
        exports = dict(table)
        symbols = {name: address for address, name in table.items()}
        if dll == "KERNEL32.dll":
            exports[create] = "CreateFileAlias"  # preferred: sorts before CreateFileW
            symbols["CreateFileAlias"] = create
        modules.append(ModuleExports(name=dll, base=0, exports=exports, symbols=symbols))
    index = build_export_index(modules, resolve_forwarders=False)
    assert index.exports["KERNEL32.dll"][create] == "CreateFileAlias"
    analysis = _analyze(process.image, index, process.main_base)
    assert analysis.disagreements == () and _found(analysis) == process.expected
    plain = {dll: dict(table) for dll, table in index.exports.items()}  # one name per address
    assert [item.directory for item in _analyze(process.image, plain, process.main_base).disagreements] == [
        "KERNEL32.dll!CreateFileW"
    ]
