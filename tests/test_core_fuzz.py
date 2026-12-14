"""Seeded fuzzing: malformed input must only ever raise PERebuilderError subclasses.

Every parser gets at least 2000 iterations from ``random.Random(42)``.
"""

from __future__ import annotations

import json
import random
import struct

import pytest

from _pe_factory import SCN_CODE, SCN_DATA, SectionSpec, build_pe, load_like_windows
from _scenario import make_process
from pe_rebuilder.core.checksum import pe_checksum
from pe_rebuilder.core.errors import PERebuilderError
from pe_rebuilder.core.exports import build_export_map, parse_export_directory, parse_exports, parse_exports_from_memory
from pe_rebuilder.core.iat_scan import find_iat_runs
from pe_rebuilder.core.import_builder import (
    build_import_table,
    describe_import_section,
    parse_import_directory,
    parse_imports,
)
from pe_rebuilder.core.layout import map_pe, unmap_pe
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.module_map import FORMAT, dump_module_map, parse_module_map
from pe_rebuilder.core.pe_parser import DataDirectory, PEHeader, parse_pe_header
from pe_rebuilder.core.rebuild import rebuild_pe
from pe_rebuilder.core.space import CallbackSpace, RegionSpace

ITERATIONS = 2000
INTERESTING = (0, 1, 2, 3, 4, 7, 8, 0x10, 0x40, 0x7F, 0x80, 0xFF, 0x100, 0x200, 0x1000, 0x7FFF, 0x8000, 0xFFFF,
               0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)


def mutate(rng: random.Random, data: bytes, hot: int = 0x400, rounds: int = 4) -> bytes:
    """Bit flips, interesting values, truncation and splices, biased to the first ``hot`` bytes."""
    out = bytearray(data)
    for _ in range(rng.randint(1, rounds)):
        if not out:
            out += bytes(rng.randrange(1, 64))
        choice = rng.random()
        limit = min(len(out), hot) if rng.random() < 0.8 else len(out)
        position = rng.randrange(max(1, limit))
        if choice < 0.3:
            out[position % len(out)] ^= 1 << rng.randrange(8)
        elif choice < 0.6:
            width = rng.choice((1, 2, 4))
            value = rng.choice(INTERESTING) & ((1 << (8 * width)) - 1)
            if position + width <= len(out):
                out[position : position + width] = value.to_bytes(width, "little")
        elif choice < 0.75:
            out[position % len(out)] = rng.getrandbits(8)
        elif choice < 0.85:
            del out[rng.randrange(len(out)) :]
        elif choice < 0.95:
            start = rng.randrange(len(out))
            out[start : start + rng.randrange(1, 32)] = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 32)))
        else:
            out += bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 64)))
    return bytes(out)


def _seeds() -> list[bytes]:
    sections = [SectionSpec(".text", b"\x90" * 0x30, 0, SCN_CODE), SectionSpec(".data", b"D" * 8, 0x800, SCN_DATA)]
    imports = {"KERNEL32.dll": ["CreateFileW", "#5"], "USER32.dll": ["MessageBoxW"]}
    return [
        build_pe(sections=sections, imports=imports).data,
        build_pe(pe32_plus=False, sections=sections, imports=imports).data,
        build_pe(dll=True, sections=sections, exports=[("A", 0x1000), ("B", 0x1008)], export_name="x.dll").data,
        build_pe(sections=sections, directory_count=3, e_lfanew=0x40).data,
    ]


def _expect_ok_or_ours(func, *args, **kwargs):
    try:
        return func(*args, **kwargs)
    except PERebuilderError:
        return None


def test_fuzz_pe_header_parser():
    rng = random.Random(42)
    seeds = _seeds()
    parsed = 0
    for iteration in range(ITERATIONS):
        if iteration % 10 == 0:
            data = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 0x300)))
            if rng.random() < 0.5:
                data = b"MZ" + data[2:]
        else:
            data = mutate(rng, rng.choice(seeds))
        header = _expect_ok_or_ours(parse_pe_header, data)
        if header is not None:
            parsed += 1
            assert isinstance(header, PEHeader)
            assert len(header.sections) <= 1024
            assert len(header.data_directories) <= 16
            assert len(header.raw_headers) <= len(data)
    assert parsed > 100


def test_fuzz_layout_conversion():
    rng = random.Random(42)
    seeds = _seeds()
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds), hot=0x300)
        mapped = _expect_ok_or_ours(map_pe, data)
        if mapped is not None:
            rebuilt = _expect_ok_or_ours(unmap_pe, mapped)
            if rebuilt is not None:
                header = parse_pe_header(rebuilt)  # what we write must parse
                assert header.checksum == pe_checksum(rebuilt)


def _import_table():
    return build_import_table(
        [IATEntry(0x2000 + 8 * index, "k.dll" if index < 3 else "u.dll", f"F{index}" if index != 1 else "#9")
         for index in range(6)],
        0x6000,
    )


def test_fuzz_import_directory_parser():
    rng = random.Random(42)
    table = _import_table()
    for _ in range(ITERATIONS):
        data = mutate(rng, table.data, hot=0x100)
        space = RegionSpace([(0x6000, len(data), data)])
        result = _expect_ok_or_ours(parse_import_directory, space, 0x6000, rng.choice((4, 8)))
        if result is not None:
            assert all(isinstance(entry, IATEntry) and entry.module for entry in result)


def test_fuzz_import_section_description():
    rng = random.Random(42)
    table = _import_table()
    for _ in range(ITERATIONS):
        _expect_ok_or_ours(describe_import_section, mutate(rng, table.data, hot=0x100), 0x6000, 8)


def test_fuzz_imports_of_files_and_images():
    rng = random.Random(42)
    seeds = _seeds()[:2]
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds), hot=0x1000)
        _expect_ok_or_ours(parse_imports, data)
        _expect_ok_or_ours(parse_imports, data, mapped=True)


def _export_image() -> bytes:
    return load_like_windows(
        build_pe(dll=True, sections=[SectionSpec(".text", b"\xC3" * 0x20, 0, SCN_CODE)],
                 exports=[("A", 0x1000), ("B", 0x1008), ("C", 0)], forwarders={"C": "K.A"}, export_name="x.dll")
    )


def _check_module(module) -> None:
    if module is not None:
        assert len(module.exports) <= 0x10000
        build_export_map([module])


def test_fuzz_exports_from_memory():
    rng = random.Random(42)
    image = _export_image()
    base = 0x10000000
    for _ in range(ITERATIONS):
        data = mutate(rng, image, hot=len(image))

        def read(address, size, blob=data):
            offset = address - base
            return blob[offset : offset + size] if offset >= 0 else b""

        _check_module(_expect_ok_or_ours(parse_exports_from_memory, read, base, size_limit=len(data) + 1))


def test_fuzz_exports_of_files():
    rng = random.Random(42)
    seed = _seeds()[2]
    for _ in range(ITERATIONS):
        _check_module(_expect_ok_or_ours(parse_exports, mutate(rng, seed, hot=len(seed)), base=0x10000000))


def test_fuzz_exports_of_files_whose_sections_share_raw_data():
    """Many section headers mapping the same raw data: whatever the
    mutations do to them, parsing raises only PERebuilderError and never
    copies the file once per section (32 MiB here before the fix).  Every
    tenth input is parsed under tracemalloc (tracing every one is slow)."""
    import tracemalloc

    from _pe_factory import shared_raw_data_pe

    rng = random.Random(42)
    size, sections = 0x40000, 128
    seeds = [shared_raw_data_pe(size, distinct_vas=distinct, sections=sections) for distinct in (False, True)]
    hot = parse_pe_header(seeds[0]).size_of_headers + 0x100  # the headers, section table and export directory
    worst = parsed = traced = 0
    for iteration in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds), hot=hot)
        if iteration % 10:
            module = _expect_ok_or_ours(parse_exports, data, base=0x10000000)
        else:
            tracemalloc.start()
            try:
                module = _expect_ok_or_ours(parse_exports, data, base=0x10000000)
                worst = max(worst, tracemalloc.get_traced_memory()[1])
            finally:
                tracemalloc.stop()
            traced += 1
        parsed += module is not None
        _check_module(module)
    assert traced == ITERATIONS // 10 and worst < 4 * 1024 * 1024
    assert parsed > ITERATIONS // 2


def test_fuzz_export_directory_parser():
    rng = random.Random(42)
    image = _export_image()
    for _ in range(ITERATIONS):
        data = mutate(rng, image[0x2000:0x3000], hot=0x200)
        space = RegionSpace([(0x2000, len(data), data)])
        _check_module(_expect_ok_or_ours(
            parse_export_directory, space, rng.choice((0, 0x10000000, (1 << 64) - 0x1000)),
            DataDirectory(0x2000, rng.choice((0x40, 0x100, 0x1000)))
        ))


def test_fuzz_callback_space():
    rng = random.Random(42)
    for _ in range(ITERATIONS):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 0x3000)))
        holes = {rng.randrange(0, 4) for _ in range(rng.randrange(0, 3))}

        def read(address, size, blob=blob, holes=holes):
            if address // 0x1000 in holes:
                return b""
            return blob[address : address + size]

        space = CallbackSpace(read, 0, size_limit=rng.choice((0x1000, 0x3000, 0x10000)))
        rva = rng.randrange(0, 0x4000)
        _expect_ok_or_ours(space.read, rva, rng.randrange(0, 0x2000))
        _expect_ok_or_ours(space.cstring, rva, rng.randrange(1, 0x100))
        assert len(space.read_prefix(rva, 0x100)) <= 0x100


def _module_map_seed() -> str:
    return json.dumps(
        {
            "format": FORMAT,
            "version": 1,
            "modules": [
                {"name": "a.dll", "base": "0x10000000", "path": "C:/x/a.dll"},
                {"name": "b.dll", "base": 4096, "exports": {"0x1000": "F", "0x1010": "#2"}},
            ],
        }
    )


def test_fuzz_module_map_parser():
    rng = random.Random(42)
    seed = _module_map_seed()
    alphabet = '{}[]",:0123456789abcdefx-.eE \\un"'
    for iteration in range(ITERATIONS):
        if iteration % 2:
            text = list(seed)
            for _ in range(rng.randint(1, 6)):
                position = rng.randrange(len(text))
                action = rng.random()
                if action < 0.4:
                    text[position] = rng.choice(alphabet)
                elif action < 0.7:
                    del text[position]
                else:
                    text.insert(position, rng.choice(alphabet))
            document: object = "".join(text)
        else:
            document = mutate(rng, seed.encode(), hot=len(seed))
        result = _expect_ok_or_ours(parse_module_map, document)
        if result is not None:
            assert parse_module_map(dump_module_map(result)) == result


def test_fuzz_iat_scan():
    rng = random.Random(42)
    process = make_process()
    exports = process.module_exports()
    for _ in range(ITERATIONS):
        image = mutate(rng, process.image, hot=len(process.image), rounds=8)
        result = _expect_ok_or_ours(
            find_iat_runs, image, exports, process.main_base, max_gap=rng.randrange(0, 4), min_run=rng.randrange(1, 3)
        )
        if result is not None:
            rvas = [entry.rva for entry in result.entries]
            assert rvas == sorted(rvas) and len(set(rvas)) == len(rvas)


def test_fuzz_rebuild_pipeline():
    rng = random.Random(42)
    processes = [make_process(), make_process(pe32_plus=False)]
    exports = [process.module_exports() for process in processes]
    rebuilt = 0
    for _ in range(ITERATIONS):
        index = rng.randrange(2)
        process = processes[index]
        image = mutate(rng, process.image, hot=0x400 if rng.random() < 0.7 else len(process.image))
        result = _expect_ok_or_ours(rebuild_pe, image, exports[index], process.main_base)
        if result is not None:
            rebuilt += 1
            header = parse_pe_header(result.data)
            assert header.checksum == pe_checksum(result.data)
            if result.import_table is not None:
                assert sorted(e.rva for e in parse_imports(result.data, header)) == sorted(
                    e.rva for e in result.import_table.entries
                )
    assert rebuilt > 200


@pytest.mark.parametrize("seed", range(3))
def test_fuzz_import_builder_round_trip(seed):
    """Random valid entry sets always build, parse back and survive the writer."""
    rng = random.Random(42 + seed)
    for _ in range(ITERATIONS // 3 + 1):
        pointer_size = rng.choice((4, 8))
        count = rng.randrange(1, 40)
        slots = sorted(rng.sample(range(0x100, 0x400), count))
        modules = [rng.choice(("KERNEL32.dll", "user32.dll", "x.dll", "ntdll.dll")) for _ in slots]
        names = [
            f"#{rng.randrange(0, 0x10000)}" if rng.random() < 0.2 else "".join(rng.choice("abcXYZ_?@$") for _ in range(rng.randrange(1, 20)))
            for _ in slots
        ]
        entries = [IATEntry(slot * pointer_size, module, name) for slot, module, name in zip(slots, modules, names)]
        table = build_import_table(entries, 0x10000, pointer_size=pointer_size, alignment=rng.choice((1, 0x10, 0x200)))
        space = RegionSpace([(0x10000, len(table.data), table.data)])
        parsed = parse_import_directory(space, 0x10000, pointer_size)
        assert [(e.rva, e.module.lower(), e.name) for e in parsed] == [
            (e.rva, e.module.lower(), e.name) for e in sorted(entries)
        ]
        assert struct.unpack_from("<5I", table.data, 20 * len(table.descriptors)) == (0, 0, 0, 0, 0)


# ------------------------------------- delay-load, TLS/load-config, API set and override parsers


def _directory_seeds():
    from _images import Image, add_delay_import

    delay = Image()
    add_delay_import(
        delay, descriptor=delay.rva[".rdata"], dll="WINHTTP.dll", functions=["WinHttpOpen", "#5"],
        iat=delay.rva[".data"], names_table=delay.rva[".rdata"] + 0x100, strings=delay.rva[".rdata"] + 0x200,
        module_handle=delay.rva[".data"] + 0x80,
    )
    return [make_process(wipe_imports=False).image, make_process(pe32_plus=False, wipe_imports=False).image, delay.bytes()]


def test_fuzz_in_memory_directories_never_raise():
    from pe_rebuilder.core.directories import read_delay_directory, read_import_directory

    rng = random.Random(42)
    seeds = _directory_seeds()
    parsed = attempts = 0
    while parsed < ITERATIONS and attempts < 4 * ITERATIONS:  # every parser gets ITERATIONS inputs
        attempts += 1
        image = mutate(rng, rng.choice(seeds), hot=0x5000, rounds=8)
        header = _expect_ok_or_ours(parse_pe_header, image)
        if header is None:
            continue
        found = read_import_directory(image, header)  # never raises
        descriptors, problems = read_delay_directory(image, header, rng.choice((0, header.image_base)))
        parsed += 1
        assert all(entry.module and entry.name for entry in found.entries)
        assert all(len(descriptor.names) == len(descriptor.hints) for descriptor in descriptors)
    assert parsed == ITERATIONS


def _relocation_blocks(rng: random.Random, header: PEHeader, size: int) -> bytes:
    """Relocation blocks that mostly hold pointer entries, so the relocated
    pointers and the load base inference get work, not only rejections."""
    kind = 10 if header.is_pe32_plus else 3
    blocks = b""
    for _ in range(rng.randrange(1, 4)):
        page = rng.choice((0x1000, 0x2000, rng.randrange(0, size + 0x1000) & ~0xFFF))
        entries = [(rng.choice((kind, kind, kind, 0, rng.randrange(16))) << 12) | rng.randrange(0x1000)
                   for _ in range(rng.randrange(0, 24))]
        body = b"".join(struct.pack("<H", entry) for entry in entries)
        blocks += struct.pack("<II", page, rng.choice((8 + len(body), 8 + len(body), rng.randrange(0, 0x40)))) + body
    return blocks


def test_fuzz_fixups_never_raise():
    from pe_rebuilder.core.fixups import (
        analyze_relocations,
        infer_load_base,
        read_load_config,
        read_tls,
        relocated_pointers,
    )

    rng = random.Random(42)
    seeds = [make_process().image, make_process(pe32_plus=False).image]
    checked = attempts = 0
    while checked < ITERATIONS and attempts < 4 * ITERATIONS:  # every parser gets ITERATIONS inputs
        attempts += 1
        image = bytearray(mutate(rng, rng.choice(seeds), hot=0x6000, rounds=8))
        header = _expect_ok_or_ours(parse_pe_header, bytes(image))
        if header is None:
            continue
        if rng.random() < 0.5 and len(header.data_directories) > 5:  # a relocation directory with pointers
            blocks = _relocation_blocks(rng, header, len(image))
            at = rng.choice((0x200, len(image) // 2, max(0, len(image) - len(blocks))))
            image[at : at + len(blocks)] = blocks
            offset = header.optional_header_offset + (112 if header.is_pe32_plus else 96) + 8 * 5
            struct.pack_into("<II", image, offset, at, rng.choice((len(blocks), len(blocks) + 2, 0x40)))
        for index in (5, 9, 10):  # point the relocation, TLS or load config directory somewhere random
            if rng.random() < 0.3 and len(header.data_directories) > index:
                offset = header.optional_header_offset + (112 if header.is_pe32_plus else 96) + 8 * index
                struct.pack_into("<II", image, offset, rng.randrange(0, len(image) + 0x100), rng.choice((0, 8, 0x40, 0x200)))
        header = parse_pe_header(bytes(image))
        report = analyze_relocations(bytes(image), header, header.image_base)
        assert len(report.problems) <= 8
        values = relocated_pointers(bytes(image), header)
        assert all(0 <= value < 1 << (8 * header.pointer_size) for value in values)
        preferred = rng.choice((None, header.image_base, rng.getrandbits(8 * header.pointer_size)))
        base = infer_load_base(bytes(image), header, preferred=preferred)
        assert base is None or base == preferred or len(values) >= 8
        read_tls(bytes(image), header, header.image_base)
        read_load_config(bytes(image), header, header.image_base)
        checked += 1
    assert checked == ITERATIONS


def test_fuzz_api_set_schema():
    from pe_rebuilder.core.apiset import parse_api_set_schema
    from test_core_apiset import CONTRACTS, schema

    rng = random.Random(42)
    seed = schema(CONTRACTS)
    for _ in range(ITERATIONS):
        result = _expect_ok_or_ours(parse_api_set_schema, mutate(rng, seed, hot=len(seed)))
        if result is not None:
            assert all(isinstance(key, str) and isinstance(value, str) and value for key, value in result.items())


def test_fuzz_import_overrides():
    from pe_rebuilder.core.overrides import FORMAT as OVERRIDES_FORMAT
    from pe_rebuilder.core.overrides import dump_import_overrides, parse_import_overrides

    rng = random.Random(42)
    seed = json.dumps(
        {"format": OVERRIDES_FORMAT, "version": 1, "mode": "merge",
         "slots": {"0x3000": "KERNEL32.dll!CreateFileW", "0x3008": "drop", "0x3010": "a.dll!#4"}, "unresolved": {}}
    )
    for _ in range(ITERATIONS):
        result = _expect_ok_or_ours(parse_import_overrides, mutate(rng, seed.encode(), hot=len(seed)))
        if result is not None:
            entries = [IATEntry(rva, module, name) for rva, (module, name) in result.imports.items()]
            assert parse_import_overrides(dump_import_overrides(entries, mode=result.mode)).imports == result.imports


def test_fuzz_stub_decoder_never_raises():
    from pe_rebuilder.core.trampoline import follow_stub, trace_stub

    rng = random.Random(42)
    prefixes = [b"\xE9", b"\xEB", b"\xFF\x25", b"\x48\xFF\x25", b"\x68", b"\xB8", b"\x48\xB8", b"\x49\xBB", b"\x90\x90"]
    for _ in range(ITERATIONS):
        code = rng.choice(prefixes) + bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 24)))
        memory = {0x1000: code, 0x2000: bytes(rng.getrandbits(8) for _ in range(32))}

        def read(address, size, memory=memory):
            for start, data in memory.items():
                if start <= address < start + len(data):
                    return data[address - start : address - start + size]
            return b""

        pointer_size = rng.choice((4, 8))
        destination = follow_stub(read, 0x1000, pointer_size)
        assert destination is None or 0 <= destination < 1 << (8 * pointer_size)
        trace_stub(read, 0x1000, lambda address: address == 0x2000, pointer_size, max_hops=rng.randrange(1, 6))


def test_fuzz_analysis_and_overlays():
    from pe_rebuilder.core.iat_analysis import AnalysisOptions, analyze_iat
    from pe_rebuilder.core.overlay import find_overlay

    rng = random.Random(42)
    processes = [make_process(), make_process(wipe_imports=False), make_process(pe32_plus=False, wipe_imports=False)]
    exports = [process.module_exports() for process in processes]
    for _ in range(ITERATIONS):
        index = rng.randrange(len(processes))
        process = processes[index]
        image = mutate(rng, process.image, hot=len(process.image), rounds=8)
        header = _expect_ok_or_ours(parse_pe_header, image)
        if header is None:
            continue
        noise = bytes(rng.getrandbits(8) for _ in range(64))

        def reader(address, size, noise=noise):
            return noise[:size] if rng.random() < 0.5 else None

        options = AnalysisOptions(
            delay_imports=rng.choice(("keep", "import")), require_code_refs=rng.random() < 0.5,
            use_import_directory=rng.random() < 0.8,
        )
        analysis = _expect_ok_or_ours(
            analyze_iat, image, header, rng.choice((exports[index], None)), process.main_base, options=options,
            memory_reader=reader, private_ranges=[(0x7FF000000000, 0x7FF100000000)],
        )
        if analysis is not None:
            rvas = [entry.rva for entry in analysis.entries]
            assert rvas == sorted(rvas) and len(set(rvas)) == len(rvas)
        _expect_ok_or_ours(find_overlay, mutate(rng, process.main.data + b"OVERLAY", hot=0x400))
