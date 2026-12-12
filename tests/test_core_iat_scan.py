from __future__ import annotations

import random
import struct

import pytest

from _scenario import make_process
from pe_rebuilder.core import iat_scan
from pe_rebuilder.core.errors import Cancelled, ScanError
from pe_rebuilder.core.iat_scan import IATEntry, build_export_lookup, find_iat_runs, scan_iat

BASE = 0x140000000
K32 = 0x7FFA00000000
U32 = 0x7FF900000000
EXPORTS = {
    "KERNEL32.dll": {K32 + 0x1000: "CreateFileW", K32 + 0x1010: "CloseHandle", K32 + 0x1020: "#7"},
    "USER32.dll": {U32 + 0x1000: "MessageBoxW"},
}


def _image(slots: dict[int, int], size: int = 0x3000, pointer_size: int = 8, noise: bool = True) -> bytes:
    rng = random.Random(42)
    data = bytearray(rng.getrandbits(8) for _ in range(size)) if noise else bytearray(size)
    data[0:2] = b"XX"  # no PE header: the pointer size comes from the arguments
    for rva, value in slots.items():
        struct.pack_into("<Q" if pointer_size == 8 else "<I", data, rva, value)
    return bytes(data)


def test_known_pointer_values():
    slots = {
        0x2000: K32 + 0x1000,
        0x2008: K32 + 0x1010,
        0x2010: K32 + 0x1020,
        0x2018: 0,
        0x2020: U32 + 0x1000,
        0x2028: 0,
    }
    image = _image(slots)
    entries = scan_iat(image, EXPORTS, BASE, pointer_size=8)
    assert [(entry.rva, entry.module, entry.name, entry.address) for entry in entries] == [
        (0x2000, "KERNEL32.dll", "CreateFileW", K32 + 0x1000),
        (0x2008, "KERNEL32.dll", "CloseHandle", K32 + 0x1010),
        (0x2010, "KERNEL32.dll", "#7", K32 + 0x1020),
        (0x2020, "USER32.dll", "MessageBoxW", U32 + 0x1000),
    ]
    result = find_iat_runs(image, EXPORTS, BASE, pointer_size=8)
    assert len(result.runs) == 1
    run = result.runs[0]
    assert (run.start_rva, run.end_rva) == (0x2000, 0x2028)
    assert run.modules == ["KERNEL32.dll", "USER32.dll"]
    assert run.unresolved == ()
    assert result.pointer_size == 8 and result.image_base == BASE


def test_gap_and_minimum_run_length():
    slots = {0x1000: K32 + 0x1000, 0x1018: K32 + 0x1010, 0x2000: U32 + 0x1000}
    image = _image(slots, noise=False)
    runs = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, max_gap=1).runs
    assert [len(run.entries) for run in runs] == [1, 1, 1]
    runs = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, max_gap=2).runs
    assert [len(run.entries) for run in runs] == [2, 1]
    runs = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, max_gap=2, min_run=2).runs
    assert [len(run.entries) for run in runs] == [2]
    assert scan_iat(image, EXPORTS, BASE, pointer_size=8, min_run=3) == []
    zero_gap = find_iat_runs(_image({0x1000: K32 + 0x1000, 0x1008: K32 + 0x1010}, noise=False), EXPORTS, BASE,
                             pointer_size=8, max_gap=0).runs
    assert len(zero_gap) == 1


def test_unresolved_slots_inside_runs():
    slots = {0x1000: K32 + 0x1000, 0x1008: 0xDEADBEEF, 0x1010: K32 + 0x1010}
    result = find_iat_runs(_image(slots, noise=False), EXPORTS, BASE, pointer_size=8)
    assert result.unresolved == [(0x1008, 0xDEADBEEF)]
    assert len(result.entries) == 2


def test_forwarded_address_follows_its_neighbours():
    shared = 0x7FFB00001000  # exported by ntdll and (as a forwarder) by kernel32
    exports = {
        "ntdll.dll": {shared: "RtlAllocateHeap", 0x7FFB00002000: "NtClose"},
        "KERNEL32.dll": {K32 + 0x1000: "CreateFileW", shared: "HeapAlloc", K32 + 0x1010: "CloseHandle"},
    }
    kernel_run = {0x1000: K32 + 0x1000, 0x1008: shared, 0x1010: K32 + 0x1010}
    ntdll_run = {0x2000: 0x7FFB00002000, 0x2008: shared}
    image = _image({**kernel_run, **ntdll_run}, noise=False)
    names = {entry.rva: (entry.module, entry.name) for entry in scan_iat(image, exports, BASE, pointer_size=8)}
    assert names[0x1008] == ("KERNEL32.dll", "HeapAlloc")
    assert names[0x2008] == ("ntdll.dll", "RtlAllocateHeap")
    # Without adjacent neighbours the module with the most votes in the run wins ...
    voted = _image({0x1000: K32 + 0x1000, 0x1010: shared, 0x1020: K32 + 0x1010}, noise=False)
    entries = scan_iat(voted, exports, BASE, pointer_size=8, max_gap=1)
    assert [entry.module for entry in entries] == ["KERNEL32.dll", "KERNEL32.dll", "KERNEL32.dll"]
    # ... and alone, the first candidate in a fixed order (case-insensitive module name).
    alone = scan_iat(_image({0x1000: shared}, noise=False), exports, BASE, pointer_size=8)
    assert [(entry.module, entry.name) for entry in alone] == [("KERNEL32.dll", "HeapAlloc")]


def test_following_neighbour_breaks_ties():
    shared = 0x7FFB00001000
    exports = {
        "a.dll": {shared: "Shared"},
        "b.dll": {shared: "Shared2", 0x7FFB00003000: "OnlyB"},
    }
    image = _image({0x1000: shared, 0x1008: 0x7FFB00003000}, noise=False)
    assert [entry.module for entry in scan_iat(image, exports, BASE, pointer_size=8)] == ["b.dll", "b.dll"]


def test_adjacent_ambiguous_slots():
    first, second = 0x7FFB00001000, 0x7FFB00001010
    exports = {"a.dll": {first: "A1", second: "A2"}, "b.dll": {first: "B1", second: "B2"}}
    image = _image({0x1000: first, 0x1008: second, 0x1018: 0x7FFB00002000}, noise=False)
    exports["b.dll"][0x7FFB00002000] = "OnlyB"
    entries = scan_iat(image, exports, BASE, pointer_size=8)
    # The first slot has no decided neighbour yet and falls back to votes (b.dll
    # has the only unambiguous slot of the run); the second follows the first.
    assert [(entry.module, entry.name) for entry in entries] == [("b.dll", "B1"), ("b.dll", "B2"), ("b.dll", "OnlyB")]


def test_candidates_are_sorted_by_module():
    exports = {"z.dll": {K32 + 0x1000: "Z"}, "k.dll": {K32 + 0x1000: "#3"}, "K.dll": {K32 + 0x1000: "Named"}}
    lookup = build_export_lookup(exports)
    assert lookup[K32 + 0x1000] == (("K.dll", "Named"), ("k.dll", "#3"), ("z.dll", "Z"))


def test_addresses_inside_the_image_and_invalid_entries_are_ignored():
    exports = {
        "self.dll": {BASE + 0x100: "Inside"},
        "k.dll": {K32 + 0x1000: "Good", "x": "bad", True: "bool", -5: "neg", 0: "zero", K32 + 0x1010: "", K32 + 0x1020: 5},
        "": {K32 + 0x2000: "NoModule"},
        7: {K32 + 0x3000: "BadModule"},
        "bad.dll": "not a mapping",
    }
    lookup = build_export_lookup(exports, pointer_size=8, exclude=(BASE, BASE + 0x3000))
    assert lookup == {K32 + 0x1000: (("k.dll", "Good"),)}
    image = _image({0x1000: BASE + 0x100, 0x1008: K32 + 0x1000}, noise=False)
    assert [entry.name for entry in scan_iat(image, exports, BASE, pointer_size=8)] == ["Good"]


def test_ranges():
    slots = {0x1000: K32 + 0x1000, 0x2000: K32 + 0x1010}
    image = _image(slots, noise=False)
    assert [entry.rva for entry in scan_iat(image, EXPORTS, BASE, pointer_size=8, ranges=[(0x1800, 0x2008)])] == [0x2000]
    assert scan_iat(image, EXPORTS, BASE, pointer_size=8, ranges=[(0x1801, 0x2007)]) == []  # slot does not fit
    assert scan_iat(image, EXPORTS, BASE, pointer_size=8, ranges=[(0x5000, 0x6000), (-10, 0)]) == []
    near = _image({0x1000: K32 + 0x1000, 0x1100: K32 + 0x1010}, noise=False)
    merged = find_iat_runs(near, EXPORTS, BASE, pointer_size=8, ranges=[(0x1000, 0x1080), (0x1080, 0x3000)], max_gap=31)
    assert len(merged.runs) == 1  # adjacent ranges are merged
    split = find_iat_runs(near, EXPORTS, BASE, pointer_size=8, ranges=[(0x1000, 0x1008), (0x1100, 0x1108)], max_gap=40)
    assert len(split.runs) == 2  # separate ranges never join
    assert len(find_iat_runs(near, EXPORTS, BASE, pointer_size=8, max_gap=30).runs) == 2
    for bad in ([(1,)], [("a", 2)], [5], [(True, 8)]):
        with pytest.raises(ScanError):
            scan_iat(image, EXPORTS, BASE, pointer_size=8, ranges=bad)  # type: ignore[arg-type]


def test_pointer_size_detection():
    k32_low = {"k.dll": {0x76001000: "Low"}}
    image32 = _image({0x1000: 0x76001000}, pointer_size=4, noise=False)
    assert [entry.rva for entry in scan_iat(image32, k32_low, 0x400000)] == [0x1000]
    assert find_iat_runs(image32, k32_low, 0x400000).pointer_size == 4
    assert find_iat_runs(image32, k32_low, 0x140000000).pointer_size == 8
    assert find_iat_runs(image32, EXPORTS, 0x400000).pointer_size == 8
    assert find_iat_runs(image32, {"x.dll": "bad"}, 0x400000).pointer_size == 4
    process = make_process(pe32_plus=False)
    assert find_iat_runs(process.image, {}, process.main_base).pointer_size == 4
    with pytest.raises(ScanError):
        scan_iat(image32, k32_low, 0x400000, pointer_size=2)
    with pytest.raises(ScanError):
        scan_iat(image32, k32_low, 0x400000, pointer_size=True)  # type: ignore[arg-type]


def test_32_bit_slots_ignore_64_bit_addresses():
    exports = {"k.dll": {0x76001000: "Low", 0x1_0000_1000: "High"}}
    image = _image({0x1000: 0x76001000, 0x1004: 0x00001000}, pointer_size=4, noise=False)
    assert [entry.name for entry in scan_iat(image, exports, 0x400000, pointer_size=4)] == ["Low"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"image_base": -1},
        {"image_base": 1 << 64},
        {"image_base": "0"},
        {"max_gap": -1},
        {"max_gap": 65},
        {"min_run": 0},
        {"min_run": True},
    ],
)
def test_invalid_arguments(kwargs):
    arguments = {"image_base": BASE, **kwargs}
    with pytest.raises(ScanError):
        find_iat_runs(b"\x00" * 64, EXPORTS, arguments.pop("image_base"), pointer_size=8, **arguments)


def test_invalid_inputs():
    with pytest.raises(ScanError):
        scan_iat(b"\x00" * 64, ["not", "a", "mapping"], BASE)  # type: ignore[arg-type]
    with pytest.raises(ScanError):
        build_export_lookup([])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        scan_iat("text", EXPORTS, BASE)  # type: ignore[arg-type]
    assert scan_iat(bytearray(64), EXPORTS, BASE, pointer_size=8) == []
    assert scan_iat(memoryview(bytes(64)), {}, BASE) == []


def test_size_limits(monkeypatch):
    monkeypatch.setattr(iat_scan, "MAX_IMAGE_SIZE", 0x100)
    with pytest.raises(ScanError, match="limit"):
        scan_iat(bytes(0x200), EXPORTS, BASE, pointer_size=8)
    monkeypatch.setattr(iat_scan, "MAX_SCAN_MATCHES", 3)
    image = _image({0x10 + 8 * index: K32 + 0x1000 for index in range(4)}, size=0x100, noise=False)
    with pytest.raises(ScanError, match="restrict"):
        scan_iat(image, EXPORTS, BASE, pointer_size=8)


def test_progress_and_cancellation(monkeypatch):
    monkeypatch.setattr(iat_scan, "_CHUNK_SLOTS", 0x40)
    image = _image({0x1000: K32 + 0x1000}, size=0x2000, noise=False)
    seen = []
    scan_iat(image, EXPORTS, BASE, pointer_size=8, progress=lambda done, total: seen.append((done, total)))
    assert seen[-1] == (0x400, 0x400) and len(seen) == 0x400 // 0x40
    calls = []

    def cancel_after_two():
        calls.append(1)
        return len(calls) > 2

    with pytest.raises(Cancelled):
        scan_iat(image, EXPORTS, BASE, pointer_size=8, is_cancelled=cancel_after_two)


def test_results_do_not_depend_on_dictionary_order():
    shared = 0x7FFB00001000
    exports = {
        "b.dll": {shared: "B", 0x7FFB00002000: "B2"},
        "a.dll": {shared: "A", 0x7FFB00003000: "A2"},
        "c.dll": {0x7FFB00004000: "C"},
    }
    image = _image({0x1000: shared, 0x1008: 0x7FFB00002000, 0x1010: shared, 0x1020: 0x7FFB00004000, 0x1028: shared})
    expected = scan_iat(image, exports, BASE, pointer_size=8)
    rng = random.Random(42)
    for _ in range(20):
        modules = list(exports.items())
        rng.shuffle(modules)
        shuffled = {}
        for module, table in modules:
            items = list(table.items())
            rng.shuffle(items)
            shuffled[module] = dict(items)
        assert scan_iat(image, shuffled, BASE, pointer_size=8) == expected


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_scan_of_a_synthetic_process(pe32_plus):
    process = make_process(pe32_plus=pe32_plus)
    entries = scan_iat(process.image, process.module_exports(), process.main_base)
    assert {entry.rva: (entry.module, entry.name) for entry in entries} == process.expected
    for entry in entries:
        assert entry.address == process.addresses[(entry.module, entry.name)]


def test_iat_entry_is_exported_from_the_scan_module():
    assert iat_scan.IATEntry is IATEntry


def test_public_modules_win_over_implementation_hosts():
    # A block of ole32 slots whose functions are all forwarded to combase.
    create, init = 0x7FFB10001000, 0x7FFB10001010
    exports = {
        "combase.dll": {create: "CoCreateInstance", init: "CoInitialize"},
        "ole32.dll": {create: "CoCreateInstance", init: "CoInitialize"},
    }
    image = _image({0x1000: create, 0x1008: init}, noise=False)
    entries = scan_iat(image, exports, BASE, pointer_size=8)
    assert [entry.module for entry in entries] == ["ole32.dll", "ole32.dll"]
    lookup = build_export_lookup(exports, pointer_size=8)
    assert [module for module, _ in lookup[create]] == ["ole32.dll", "combase.dll"]


def test_forwarding_modules_win_over_the_implementation():
    shared = 0x7FFB20001000
    exports = {"aaa.dll": {shared: "F"}, "zzz.dll": {shared: "F"}}
    plain = build_export_lookup(exports)
    assert [module for module, _ in plain[shared]] == ["aaa.dll", "zzz.dll"]
    ranked = build_export_lookup(exports, forwarded={"zzz.dll": frozenset({shared})})
    assert [module for module, _ in ranked[shared]] == ["zzz.dll", "aaa.dll"]
    from pe_rebuilder.core.exports import ExportIndex

    index = ExportIndex(exports=exports, forwarded={"zzz.dll": frozenset({shared})}, hints={"zzz.dll": {"F": 9}})
    (entry,) = scan_iat(_image({0x1000: shared}, noise=False), index, BASE, pointer_size=8)
    assert (entry.module, entry.hint) == ("zzz.dll", 9)


def test_hints_are_attached_to_entries():
    image = _image({0x1000: K32 + 0x1000, 0x1008: K32 + 0x1010}, noise=False)
    hints = {"KERNEL32.dll": {"CreateFileW": 0x55, "CloseHandle": 0x1FFFF}, "USER32.dll": "bad"}
    entries = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, hints=hints).entries
    assert [(entry.name, entry.hint, entry.source) for entry in entries] == [
        ("CreateFileW", 0x55, "scan"), ("CloseHandle", 0, "scan"),  # an out-of-range hint is dropped
    ]


def test_disagreeing_neighbours_are_settled_by_votes():
    shared = 0x7FFB00001000  # exported by ntdll and, through a forwarder, by kernel32
    exports = {
        "ntdll.dll": {shared: "RtlAllocateHeap", 0x7FFB00002000: "NtClose"},
        "KERNEL32.dll": {K32 + 0x1000: "CreateFileW", shared: "HeapAlloc", K32 + 0x1010: "CloseHandle",
                         K32 + 0x1020: "GetTickCount"},
    }
    # A hooked first slot now points into ntdll; the run's other slots are kernel32.
    image = _image({0x1000: 0x7FFB00002000, 0x1008: shared, 0x1010: K32 + 0x1010, 0x1018: K32 + 0x1020}, noise=False)
    entries = scan_iat(image, exports, BASE, pointer_size=8)
    assert entries[1].module == "KERNEL32.dll"


def test_tracing_inside_and_next_to_runs():
    stubs = {0x5000: K32 + 0x1010, 0x5010: U32 + 0x1000, 0x5020: K32 + 0x1020}
    slots = {0x1000: K32 + 0x1000, 0x1008: 0x5000, 0x1018: 0x5010, 0x1020: 0x5020, 0x2000: 0x5000}
    image = _image(slots, noise=False)
    calls = []

    def tracer(value):
        calls.append(value)
        return stubs.get(value)

    result = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=tracer)
    found = {entry.rva: (entry.name, entry.source) for entry in result.entries}
    assert found == {
        0x1000: ("CreateFileW", "scan"),
        0x1008: ("CloseHandle", "traced"),
        0x1018: ("MessageBoxW", "traced"),
        0x1020: ("#7", "traced"),
    }
    assert 0x2000 not in found  # not next to a run, not in a seed or trace range
    assert result.traced == [(0x1008, 0x5000, K32 + 0x1010), (0x1018, 0x5010, U32 + 0x1000), (0x1020, 0x5020, K32 + 0x1020)]
    assert len(set(calls)) == len(calls)  # every value is traced once
    assert result.traced_attempts == len(calls) and not result.trace_limited


def test_tracing_seed_and_value_ranges():
    image = _image({0x1000: 0x5000, 0x1008: 0x5010, 0x2000: 0x6000}, noise=False)
    stubs = {0x5000: K32 + 0x1000, 0x5010: K32 + 0x1010, 0x6000: U32 + 0x1000}
    seeded = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=stubs.get, seed_ranges=[(0x1000, 0x1010)])
    assert [entry.rva for entry in seeded.entries] == [0x1000, 0x1008]
    ranged = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=stubs.get, trace_ranges=[(0x6000, 0x7000)])
    assert [entry.rva for entry in ranged.entries] == [0x2000]
    limited = find_iat_runs(
        image, EXPORTS, BASE, pointer_size=8, tracer=stubs.get, trace_ranges=[(0x5000, 0x5800)], trace_limit=1
    )  # (the image's first bytes, "XX", read as 0x5858: outside the range)
    assert limited.trace_limited and [entry.rva for entry in limited.entries] == [0x1000, 0x1008]


def test_tracer_failures_and_bad_arguments():
    image = _image({0x1000: K32 + 0x1000, 0x1008: 0x5000}, noise=False)
    from pe_rebuilder.core.errors import ParseError

    def failing(value):
        raise ParseError("unreadable")

    assert len(find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=failing).entries) == 1
    not_an_export = find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=lambda value: 0x1234)
    assert len(not_an_export.entries) == 1
    with pytest.raises(ScanError):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer="no")  # type: ignore[arg-type]
    with pytest.raises(ScanError):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=failing, seed_ranges=[(1,)])  # type: ignore[list-item]
    with pytest.raises(ScanError):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, trace_limit=-1)
    with pytest.raises(Cancelled):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=failing, trace_ranges=[(0x5000, 0x6000)],
                      is_cancelled=iter([False, True, True, True]).__next__)
    with pytest.raises(Cancelled):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=failing, is_cancelled=iter([False, True]).__next__)


def test_too_many_traced_hits(monkeypatch):
    monkeypatch.setattr(iat_scan, "MAX_SCAN_MATCHES", 2)
    image = _image({0x1000: K32 + 0x1000, 0x1008: 0x5000, 0x1010: 0x5000}, noise=False)
    with pytest.raises(ScanError, match="restrict"):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=lambda value: K32 + 0x1010)


def _distinct_slots(start: int, count: int, first_value: int) -> dict[int, int]:
    return {start + 8 * index: first_value + 0x10 * index for index in range(count)}


def test_seed_tracing_is_budgeted(monkeypatch):
    """An IAT directory that spans the whole image, full of distinct values,
    is traced for a bounded number of slots, not for every one."""
    monkeypatch.setattr(iat_scan, "MAX_IMPORT_ENTRIES", 64)
    size = 4 * 1024 * 1024
    image = bytearray(size)
    image[0:2] = b"XX"
    struct.pack_into("<Q", image, 0x1000, K32 + 0x1000)
    for index in range(0x2000 // 8, size // 8):
        struct.pack_into("<Q", image, 8 * index, 0x10000000 + 0x10 * index)
    calls = []

    def tracer(value):
        calls.append(value)
        return None

    result = find_iat_runs(bytes(image), EXPORTS, BASE, pointer_size=8, tracer=tracer, seed_ranges=[(0x2000, size)])
    assert [entry.rva for entry in result.entries] == [0x1000]
    assert len(calls) == 2 * 64  # the seed budget; without it, all 523,264 values would be traced
    # Within the budget the seed slots are still traced.
    stubs = {0x5000: K32 + 0x1010}
    small = _image({0x1000: 0x5000}, noise=False)
    seeded_hit = find_iat_runs(small, EXPORTS, BASE, pointer_size=8, tracer=stubs.get, seed_ranges=[(0x1000, 0x1008)])
    assert [entry.rva for entry in seeded_hit.entries] == [0x1000]


def test_seed_tracing_can_be_cancelled():
    image = _image(_distinct_slots(0x100, 0x800, 0x10000000), size=0x5000, noise=False)
    calls = []

    def tracer(value):
        calls.append(value)
        return None

    def cancel_after_tracing():
        return len(calls) >= 1500

    with pytest.raises(Cancelled):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=tracer, seed_ranges=[(0, 0x5000)],
                      is_cancelled=cancel_after_tracing)
    assert 1500 <= len(calls) < 1 + 0x800  # stopped at a poll in the seed phase, before every value was traced


def test_traced_hits_stop_at_the_match_limit(monkeypatch):
    """One exact hit next to slots that all trace to an export (through one
    cached stub) must not grow the hits without bound."""
    monkeypatch.setattr(iat_scan, "MAX_SCAN_MATCHES", 1000)
    slots = {0x100: K32 + 0x1000}
    slots.update({0x108 + 8 * index: 0x5000 for index in range(10000)})
    image = _image(slots, size=0x100 + 8 * 10002, noise=False)
    calls = []

    def tracer(value):
        calls.append(value)
        return K32 + 0x1010

    resolved = []
    original = iat_scan._Tracing.resolve

    def resolve(self, value, *, bounded=False):
        result = original(self, value, bounded=bounded)
        if result is not None:
            resolved.append(value)  # every resolved value becomes a hit
        return result

    monkeypatch.setattr(iat_scan._Tracing, "resolve", resolve)
    with pytest.raises(ScanError, match="restrict"):
        find_iat_runs(image, EXPORTS, BASE, pointer_size=8, tracer=tracer)
    assert len(calls) == 1  # one value, traced once
    assert len(resolved) == 1000  # 1 exact + 1000 traced hits exceed the limit: the walk stops there


def test_slots_in_trace_ranges_are_capped(monkeypatch):
    """Slots whose values lie in private memory are traced from at most
    MAX_SCAN_MATCHES slots; the scan completes and says it was limited."""
    monkeypatch.setattr(iat_scan, "MAX_SCAN_MATCHES", 1000)
    image = _image(_distinct_slots(0x100, 10000, 0x7FF700000000), size=0x100 + 8 * 10001, noise=False)
    calls = []

    def tracer(value):
        calls.append(value)
        return None

    result = find_iat_runs(
        image, EXPORTS, BASE, pointer_size=8, tracer=tracer, trace_ranges=[(0x7FF700000000, 0x7FF800000000)]
    )
    assert result.entries == [] and result.trace_limited
    assert len(calls) <= 1000
    unlimited = find_iat_runs(
        _image(_distinct_slots(0x100, 10, 0x7FF700000000), size=0x200, noise=False), EXPORTS, BASE, pointer_size=8,
        tracer=tracer, trace_ranges=[(0x7FF700000000, 0x7FF800000000)],
    )
    assert not unlimited.trace_limited


def test_analysis_notes_a_truncated_private_memory_trace(monkeypatch):
    from pe_rebuilder.core.iat_analysis import analyze_iat
    from pe_rebuilder.core.pe_parser import parse_pe_header

    monkeypatch.setattr(iat_scan, "MAX_SCAN_MATCHES", 8)
    process = make_process()
    image = bytearray(process.image)
    data = parse_pe_header(process.image).sections[1]
    assert data.name == ".data"
    for index in range(32):  # slots that point into memory of no module
        struct.pack_into("<Q", image, data.vaddr + 0x100 + 8 * index, 0x7FF700000000 + 0x10 * index)
    analysis = analyze_iat(
        bytes(image), parse_pe_header(bytes(image)), process.module_exports(), process.main_base,
        memory_reader=lambda address, size: None, private_ranges=[(0x7FF700000000, 0x7FF800000000)],
    )
    assert analysis.scan.trace_limited
    assert any(note.startswith("stub tracing stopped after a limited number") for note in analysis.notes)
