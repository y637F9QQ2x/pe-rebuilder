from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from _pe_factory import SCN_CODE, SectionSpec, build_pe, load_like_windows
from pe_rebuilder.core.errors import ParseError
from pe_rebuilder.core.exports import (
    ExportIndex,
    ModuleExports,
    build_export_index,
    build_export_map,
    export_problems,
    module_key,
    parse_export_directory,
    parse_exports,
    parse_exports_from_memory,
    resolve_forwarder,
)
from pe_rebuilder.core.pe_parser import DataDirectory
from pe_rebuilder.core.space import RegionSpace

EXPORTS = [("Alpha", 0x1000), ("Beta", 0x1010), ("Gamma", 0x1020), ("Fwd", 0)]


def _dll(pe32_plus: bool = True):
    return build_pe(
        pe32_plus=pe32_plus,
        dll=True,
        sections=[SectionSpec(".text", b"\xC3" * 0x40, 0, SCN_CODE)],
        exports=EXPORTS,
        forwarders={"Fwd": "OTHER.Target"},
        export_name="sample.dll",
    )


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_parse_exports_of_a_file(pe32_plus):
    built = _dll(pe32_plus)
    module = parse_exports(built.data, base=0x10000000, module_name="sample.dll")
    assert module.name == "sample.dll" and module.dll_name == "sample.dll"
    assert module.base == 0x10000000
    assert module.exports == {0x10001000: "Alpha", 0x10001010: "Beta", 0x10001020: "Gamma"}
    assert module.symbols == {
        "Alpha": 0x10001000, "#1": 0x10001000,
        "Beta": 0x10001010, "#2": 0x10001010,
        "Gamma": 0x10001020, "#3": 0x10001020,
    }
    assert module.forwarders == {"Fwd": "OTHER.Target", "#4": "OTHER.Target"}
    assert module.skipped == 0
    default_base = parse_exports(built.data)
    assert set(default_base.exports) == {built.image_base + rva for rva in (0x1000, 0x1010, 0x1020)}
    assert default_base.name == "sample.dll"  # from the export directory


def test_parse_exports_of_a_memory_image():
    built = _dll()
    mapped = load_like_windows(built, image_base=0x7FF800000000)
    module = parse_exports(mapped, mapped=True, base=0x7FF800000000)
    assert module.exports == parse_exports(built.data, base=0x7FF800000000).exports


def test_parse_exports_from_memory_reader():
    built = _dll()
    base = 0x7FF800000000
    image = load_like_windows(built, image_base=base)
    reads = []

    def read(address, size):
        reads.append(address)
        offset = address - base
        return image[offset : offset + size] if 0 <= offset < len(image) else b""

    module = parse_exports_from_memory(read, base, module_name="SAMPLE.DLL")
    assert module.name == "SAMPLE.DLL"
    assert module.exports == {base + 0x1000: "Alpha", base + 0x1010: "Beta", base + 0x1020: "Gamma"}
    assert len(reads) == len(set(reads))  # each page read once
    with pytest.raises(ParseError):
        parse_exports_from_memory(lambda address, size: b"", base)
    with pytest.raises(ParseError):
        parse_exports_from_memory(lambda address, size: bytes(size), base)


def test_headers_larger_than_a_page():
    built = build_pe(
        dll=True, sections=[SectionSpec(".text", b"\xC3" * 0x40, 0, SCN_CODE)], exports=[("X", 0x2000)],
        e_lfanew=0x1100, section_alignment=0x1000,
    )
    image = load_like_windows(built)
    module = parse_exports_from_memory(lambda address, size: image[address - 0x10000000 : address - 0x10000000 + size], 0x10000000)
    assert list(module.exports.values()) == ["X"]


def _directory(
    *,
    functions: list[int],
    names: list[tuple[str, int]],
    ordinal_base: int = 1,
    blobs: dict[int, bytes] | None = None,
    counts: tuple[int, int] | None = None,
) -> tuple[RegionSpace, DataDirectory]:
    """A raw export directory at RVA 0x1000; strings are placed at 0x1800 onward."""
    data = bytearray(0x1000)
    function_count, name_count = counts or (len(functions), len(names))
    struct.pack_into("<IIHHIIIIIII", data, 0, 0, 0, 0, 0, 0, ordinal_base, function_count, name_count,
                     0x1100, 0x1400, 0x1600)
    for index, value in enumerate(functions):
        struct.pack_into("<I", data, 0x100 + 4 * index, value)
    position = 0x800
    for index, (name, ordinal_index) in enumerate(names):
        struct.pack_into("<I", data, 0x400 + 4 * index, 0x1000 + position)
        struct.pack_into("<H", data, 0x600 + 2 * index, ordinal_index)
        raw = name.encode()
        data[position : position + len(raw)] = raw
        position += len(raw) + 1
    for rva, blob in (blobs or {}).items():
        data[rva - 0x1000 : rva - 0x1000 + len(blob)] = blob
    return RegionSpace([(0x1000, 0x1000, bytes(data))]), DataDirectory(0x1000, 0xF00)


def test_ordinal_only_aliases_and_preferences():
    space, directory = _directory(
        functions=[0x5000, 0x5010, 0x5000, 0, 0x5020],
        names=[("Zed", 2), ("Alias", 0), ("Main", 0)],
        ordinal_base=10,
    )
    module = parse_export_directory(space, 0x400000, directory)
    assert module.exports == {0x405000: "Alias", 0x405010: "#11", 0x405020: "#14"}
    assert module.symbols["Main"] == module.symbols["Alias"] == module.symbols["Zed"] == 0x405000
    assert module.symbols["#10"] == module.symbols["#12"] == 0x405000
    assert "#13" not in module.symbols  # a zero function RVA is not exported


def test_malformed_entries_are_skipped():
    space, directory = _directory(
        functions=[0x5000, 0x1E00, 0x1E40, 0x5010, 0x10],
        names=[("Good", 0), ("Bad", 9), ("", 3), ("Fwd", 1), ("NoDot", 2)],
        blobs={0x1E00: b"OTHER.Func\x00", 0x1E40: b"NoDotHere\x00"},
    )
    module = parse_export_directory(space, 0x400000, directory)
    assert module.exports == {0x405000: "Good", 0x405010: "#4", 0x400010: "#5"}
    assert module.forwarders == {"Fwd": "OTHER.Func", "#2": "OTHER.Func"}
    assert module.skipped == 3  # out-of-range ordinal index, empty name, forwarder without a dot


def test_unreadable_strings_are_skipped():
    data = bytearray(0x190)
    struct.pack_into("<IIHHIIIIIII", data, 0, 0, 0, 0, 0, 0x9000, 1, 2, 2, 0x1100, 0x1110, 0x1120)
    struct.pack_into("<II", data, 0x100, 0x5000, 0x1180)  # function 2 forwards to the string at 0x1180
    struct.pack_into("<II", data, 0x110, 0x1130, 0x9000)  # the second name is not mapped
    struct.pack_into("<HH", data, 0x120, 1, 0)
    data[0x130:0x133] = b"Fw\x00"
    data[0x180:0x190] = b"A" * 0x10  # the forwarder string runs off the end of memory
    space = RegionSpace([(0x1000, len(data), bytes(data))])
    module = parse_export_directory(space, 0, DataDirectory(0x1000, 0x190))
    assert module.dll_name == ""  # the DLL name is not mapped either
    assert module.exports == {0x5000: "#1"}
    assert module.forwarders == {}
    assert module.skipped == 2
    assert module.name_unreadable
    assert export_problems([replace(module, name="probe.dll")]) == [
        "at least 2 malformed export entries of probe.dll were ignored; IAT slots that hold them may be named by "
        "ordinal or not matched",
        "the DLL name in the export directory of probe.dll could not be read",
    ]


def test_export_problems_name_each_module_once():
    space, directory = _directory(functions=[0x5000, 0x5010], names=[("Good", 0), ("Bad", 9)])
    module = parse_export_directory(space, 0x400000, directory, module_name="one.dll")
    assert module.skipped == 1 and not module.name_unreadable  # name_rva 0: no DLL name to read
    assert export_problems([module]) == [
        "at least 1 malformed export entry of one.dll was ignored; IAT slots that hold them may be named by "
        "ordinal or not matched"
    ]
    clean = parse_exports(_dll().data, base=0x10000000)
    assert export_problems([clean]) == [] and not clean.name_unreadable
    assert export_problems([ModuleExports(name="", base=0x1000, skipped=3)])[0].startswith(
        "at least 3 malformed export entries of the module at 0x1000 were ignored"
    )


def test_ordinals_above_the_limit_and_address_overflow():
    space, directory = _directory(functions=[0x10, 0x20], names=[], ordinal_base=0xFFFF)
    module = parse_export_directory(space, 0, directory)
    assert module.exports == {0x10: "#65535"} and module.skipped == 1
    space, directory = _directory(functions=[0x3000], names=[("Big", 0)])
    overflow = parse_export_directory(space, (1 << 64) - 0x800, directory)
    assert overflow.exports == {} and overflow.skipped == 1


def test_malformed_directories_raise():
    space, directory = _directory(functions=[0x5000], names=[], counts=(0x10001, 0))
    with pytest.raises(ParseError, match="limit"):
        parse_export_directory(space, 0, directory)
    space, directory = _directory(functions=[0x5000], names=[], counts=(0x800, 0))
    with pytest.raises(ParseError):
        parse_export_directory(space, 0, directory)  # function table runs past the region
    with pytest.raises(ParseError):
        parse_export_directory(space, 0, DataDirectory(0x8000, 0x40))
    with pytest.raises(ParseError):
        parse_export_directory(space, -1, directory)
    empty = parse_export_directory(space, 0x1000, DataDirectory())
    assert empty.exports == {} and empty.base == 0x1000


def test_module_key():
    assert module_key(r"C:\Windows\System32\KERNEL32.DLL") == "kernel32"
    assert module_key("ntdll") == "ntdll"
    assert module_key("api-ms-win-core-heap-l1-1-0.dll") == "api-ms-win-core-heap-l1-1-0"
    assert module_key("/usr/lib/libc.so") == "libc"
    assert module_key(".dll") == ".dll"
    assert module_key("  User32.Dll ") == "user32"


def _module(name, base, exports=None, forwarders=None, dll_name=""):
    exports = exports or {}
    symbols = {label: address for address, label in exports.items()}
    return ModuleExports(name=name, base=base, exports=exports, symbols=symbols, forwarders=forwarders or {}, dll_name=dll_name)


def test_forwarders_are_resolved():
    ntdll = _module("ntdll.dll", 0x7000, {0x7100: "RtlAllocateHeap", 0x7200: "#9"})
    kernelbase = _module("KERNELBASE.dll", 0x8000, {0x8100: "GetTickCount"}, {"Chained": "NTDLL.RtlAllocateHeap"})
    kernel32 = _module(
        "KERNEL32.DLL",
        0x9000,
        {0x9100: "CreateFileW"},
        {
            "HeapAlloc": "NTDLL.RtlAllocateHeap",
            "ByOrdinal": "ntdll.#9",
            "ViaChain": "KERNELBASE.Chained",
            "ApiSet": "api-ms-win-core-sysinfo-l1-1-0.GetTickCount",
            "Missing": "NOWHERE.Func",
            "NoFunc": "NTDLL.DoesNotExist",
            "Loop": "KERNEL32.Loop",
            "Bad": "nodot",
            "AlsoHeap": "NTDLL.RtlAllocateHeap",
        },
    )
    mapping = build_export_map([ntdll, kernelbase, kernel32])
    assert mapping["KERNEL32.DLL"] == {
        0x9100: "CreateFileW",
        0x7100: "AlsoHeap",  # both forward to the same address: the smaller name wins
        0x7200: "ByOrdinal",
        0x8100: "ApiSet",
    }
    assert mapping["KERNELBASE.dll"] == {0x8100: "GetTickCount", 0x7100: "Chained"}
    assert build_export_map([ntdll, kernel32], resolve_forwarders=False)["KERNEL32.DLL"] == {0x9100: "CreateFileW"}


def test_resolve_forwarder_edge_cases():
    ntdll = _module("ntdll.dll", 0x7000, {0x7100: "Real"}, {"A": "NTDLL.B", "B": "NTDLL.A", "Hop": "NTDLL.Real"})
    modules = {"ntdll": ntdll}
    assert resolve_forwarder("NTDLL.Real", modules) == 0x7100
    assert resolve_forwarder("NTDLL.Hop", modules) == 0x7100
    assert resolve_forwarder("NTDLL.A", modules) is None  # a loop
    assert resolve_forwarder("NTDLL.Hop", modules, max_depth=1) is None
    for bad in ("Real", ".Real", "NTDLL.", ""):
        assert resolve_forwarder(bad, modules) is None
    assert resolve_forwarder("api-ms-win-x.Real", modules) == 0x7100
    assert resolve_forwarder("api-ms-win-x.Nope", modules) is None
    hosts = {"other": _module("other.dll", 0, {0x50: "F"}), "kernelbase": _module("kernelbase.dll", 0, {0x60: "F"})}
    assert resolve_forwarder("ext-ms-win-y.F", hosts) == 0x60  # the usual host DLLs come first
    forwarding_host = {"kernelbase": _module("kernelbase.dll", 0, {}, {"F": "OTHER.F"}), "other": hosts["other"]}
    assert resolve_forwarder("api-ms-z.F", forwarding_host) == 0x50


def test_direct_exports_win_and_dll_names_are_keys():
    module = _module("renamed.dll", 0x1000, {0x1100: "Direct"}, {"Fwd": "INTERNAL.Direct"}, dll_name="internal.dll")
    assert build_export_map([module]) == {"renamed.dll": {0x1100: "Direct"}}
    merged = build_export_map([_module("a.dll", 0, {0x10: "Zed"}), _module("a.dll", 0, {0x10: "Alpha"})])
    assert merged == {"a.dll": {0x10: "Alpha"}}
    merged = build_export_map([_module("a.dll", 0, {0x10: "Alpha"}), _module("a.dll", 0, {0x10: "Zed"})])
    assert merged == {"a.dll": {0x10: "Alpha"}}
    # A resolved forwarder never replaces a better name already in the mapping.
    target = _module("t.dll", 0, {0x10: "Real"})
    first = _module("a.dll", 0, {0x10: "Alpha"})
    second = _module("a.dll", 0, {}, {"Zed": "T.Real"})
    assert build_export_map([target, first, second])["a.dll"] == {0x10: "Alpha"}


def test_hints_and_sizes():
    built = _dll()
    module = parse_exports(built.data, base=0x10000000)
    # Names are sorted in the name pointer table: Alpha, Beta, Fwd, Gamma.
    assert module.hints == {"Alpha": 0, "Beta": 1, "Fwd": 2, "Gamma": 3}
    assert module.size == built.size_of_image
    mapped = load_like_windows(built, image_base=0x7FF800000000)

    def reader(address, size):
        offset = address - 0x7FF800000000
        return mapped[offset : offset + size] if 0 <= offset < len(mapped) else b""

    live = parse_exports_from_memory(reader, 0x7FF800000000)
    assert live.size == built.size_of_image and live.hints == module.hints
    limited = parse_exports_from_memory(reader, 0x7FF800000000, size_limit=built.size_of_image + 0x10000)
    assert limited.size == built.size_of_image


def test_export_index_records_forwarding_and_ranges():
    from dataclasses import replace

    from pe_rebuilder.core.exports import build_export_index

    ntdll = replace(_module("ntdll.dll", 0x7000, {0x7100: "RtlAllocateHeap"}), size=0x1000, hints={"RtlAllocateHeap": 5})
    kernel32 = _module("KERNEL32.dll", 0x9000, {0x9100: "CreateFileW"}, {"HeapAlloc": "NTDLL.RtlAllocateHeap"})
    mapped = ModuleExports(
        name="map.dll", base=0x5000, exports={0x5100: "Own"}, symbols={"Own": 0x5100},
        resolved={0x7100: "Heap", 0x5100: "Shadow"},
    )
    index = build_export_index([ntdll, kernel32, mapped])
    assert index.exports["KERNEL32.dll"] == {0x9100: "CreateFileW", 0x7100: "HeapAlloc"}
    assert index.forwarded == {"KERNEL32.dll": frozenset({0x7100}), "map.dll": frozenset({0x7100})}
    assert index.exports["map.dll"] == {0x5100: "Own", 0x7100: "Heap"}  # a resolved entry never hides an export
    assert index.hints["ntdll.dll"] == {"RtlAllocateHeap": 5}
    assert index.ranges == ((0x7000, 0x8000, "ntdll.dll"),)
    assert index.module_at(0x7FFF) == "ntdll.dll" and index.module_at(0x8000) is None
    assert index.export_count == 5
    plain = build_export_index([kernel32, ntdll], resolve_forwarders=False)
    assert plain.forwarded == {} and plain.exports["KERNEL32.dll"] == {0x9100: "CreateFileW"}
    twice = ModuleExports(name="two.dll", base=0, resolved={0x10: "Zed", 0x20: "Alpha"})
    duplicate = ModuleExports(name="two.dll", base=0, resolved={0x10: "Alpha"})
    assert build_export_index([twice, duplicate]).exports["two.dll"] == {0x10: "Alpha", 0x20: "Alpha"}
    best = ModuleExports(name="best.dll", base=0, resolved={0x10: "Zed"}, forwarders={"Alpha": "MAP.Own"})
    assert build_export_index([mapped, best]).exports["best.dll"] == {0x10: "Zed", 0x5100: "Alpha"}


def test_api_set_schema_picks_the_host():
    other = _module("other.dll", 0, {0x50: "F"})
    kernelbase = _module("kernelbase.dll", 0, {0x60: "F"})
    modules = {"other": other, "kernelbase": kernelbase}
    schema = {"api-ms-win-core-x-l1-1": "other.dll", "api-ms-win-gone-l1-1": "missing.dll"}
    assert resolve_forwarder("api-ms-win-core-x-l1-1-0.F", modules, api_sets=schema) == 0x50
    assert resolve_forwarder("api-ms-win-core-x-l1-1-0.F", modules) == 0x60  # heuristic: hosts first
    assert resolve_forwarder("api-ms-win-gone-l1-1-0.F", modules, api_sets=schema) == 0x60
    caller = _module("caller.dll", 0x1000, {}, {"F": "api-ms-win-core-x-l1-1-0.F"})
    assert build_export_map([caller, other, kernelbase], api_sets=schema)["caller.dll"] == {0x50: "F"}


def test_api_set_host_that_forwards_back_to_the_contract_falls_back_to_the_usual_hosts():
    """kernel32 forwards to API sets whose default host is kernel32 itself."""
    kernel32 = _module("KERNEL32.DLL", 0x9000, {0x9100: "Own"}, {
        "F": "api-ms-win-core-x-l1-1-0.F", "G": "API-MS-Win-Core-X-L1-1-1.G", "H": "NTDLL.H", "Lost": "api-ms-win-core-x-l1-1-0.Lost",
    })
    kernelbase = _module("kernelbase.dll", 0x8000, {0x8100: "F", 0x8200: "G"})
    ntdll = _module("ntdll.dll", 0x7000, {0x7100: "H"})
    modules = {"kernel32": kernel32, "kernelbase": kernelbase, "ntdll": ntdll}
    schema = {"api-ms-win-core-x-l1-1": "kernel32.dll"}
    assert resolve_forwarder("api-ms-win-core-x-l1-1-0.F", modules, api_sets=schema) == 0x8100
    assert resolve_forwarder("api-ms-win-core-x-l1-1-0.G", modules, api_sets=schema) == 0x8200  # other version, case
    assert resolve_forwarder("api-ms-win-core-x-l1-1-0.H", modules, api_sets=schema) == 0x7100  # a real forwarder is followed
    assert resolve_forwarder("api-ms-win-core-x-l1-1-0.Own", modules, api_sets=schema) == 0x9100
    assert resolve_forwarder("api-ms-win-core-x-l1-1-0.Lost", modules, api_sets=schema) is None  # no host has it
    assert build_export_map([kernel32, kernelbase, ntdll], api_sets=schema)["KERNEL32.DLL"] == {
        0x9100: "Own", 0x8100: "F", 0x8200: "G", 0x7100: "H",
    }


def test_the_export_index_keeps_every_name_of_an_address():
    """Aliases and ordinals are kept next to the preferred name, also for
    forwarders and for the resolved entries of a module map."""
    built = build_pe(
        dll=True,
        sections=[SectionSpec(".text", b"\xC3" * 0x100, 0, SCN_CODE)],
        exports=[("Beta", 0x1000), ("Alpha", 0x1000), ("Gamma", 0x1010)],
        export_name="x.dll",
    )
    module = parse_exports(built.data, base=0x10000000)
    index = build_export_index([module])
    alpha = 0x10000000 + built.exports["Alpha"]
    names = index.aliases["x.dll"][alpha]
    assert names[0] == "Alpha" == index.exports["x.dll"][alpha]
    assert set(names) == {"Alpha", "Beta"} | {name for name in names if name.startswith("#")}
    assert any(name.startswith("#") for name in names)
    assert index.names_at("x.dll", alpha) == names
    assert index.names_at("x.dll", 0x1) == () and index.names_at("nope.dll", alpha) == ()
    bare = ExportIndex(exports={"y.dll": {0x20: "F"}})
    assert bare.names_at("y.dll", 0x20) == ("F",)
    mapped = ModuleExports(
        name="map.dll", base=0, exports={0x10: "Own"}, symbols={"Own": 0x10, "#3": 0x10, "Heap": 0x70, "#9": 0x70},
        resolved={0x70: "Heap"},
    )
    target = ModuleExports(name="nt.dll", base=0, exports={0x70: "RtlHeap"}, symbols={"RtlHeap": 0x70})
    joined = build_export_index([mapped, target])
    assert joined.aliases["map.dll"] == {0x10: ("Own", "#3"), 0x70: ("Heap", "#9")}
    forwarding = _module("fw.dll", 0, {}, {"Fwd": "NT.RtlHeap", "#5": "NT.RtlHeap"})
    assert build_export_index([forwarding, target]).aliases["fw.dll"] == {0x70: ("Fwd", "#5")}
