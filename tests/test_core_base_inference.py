"""Inferring the address an image was relocated to from its relocated pointers."""

from __future__ import annotations

import os
import random
import struct
import time

import pytest

from _images import Image
from pe_rebuilder.core.constants import DIR_BASERELOC, DIR_EXCEPTION, MACHINE_AMD64, MACHINE_I386, PE32_MAGIC
from pe_rebuilder.core.errors import Cancelled
from pe_rebuilder.core.fixups import MIN_INFERENCE_POINTERS, infer_load_base, relocated_pointers
from pe_rebuilder.core.pe_parser import DataDirectory, PEHeader, Section, parse_pe_header
from pe_rebuilder.core.rebuild import RELOCATIONS_KEEP, RELOCATIONS_STRIP, RebuildOptions, rebuild_pe
from pe_rebuilder.core.report import render_rebuild_markdown

DIR64, HIGHLOW = 10, 3
HEADER_BASE = 0x140000000
LOADED_AT = 0x7FF6_1230_0000


def _relocate(image: Image, targets: list[int], base: int, *, kind: int = DIR64) -> list[int]:
    """Store ``base + rva`` for each RVA of ``targets`` in consecutive .data
    pointers and describe them with one relocation block (as a loader that
    relocated the image to ``base`` leaves them)."""
    data = image.rva[".data"]
    slots = []
    for index, rva in enumerate(targets):
        slot = data + index * image.pointer_size
        image.pointer(slot, base + rva)
        slots.append(slot)
    entries = b"".join(struct.pack("<H", (kind << 12) | (slot - data)) for slot in slots)
    block = struct.pack("<II", data, 8 + len(entries)) + entries
    at = image.rva[".rdata"]
    image.write(at, block)
    image.directory(DIR_BASERELOC, at, len(block))
    return slots


def _spread(image: Image) -> list[int]:
    """Pointer targets all over the image, as real code and data have them."""
    text, rdata, data = image.rva[".text"], image.rva[".rdata"], image.rva[".data"]
    return [text, text + 0x10, text + 0x3F0, rdata + 0x100, rdata + 0x200, data + 0x300, data + 0x380, data + 0x3F8]


def test_relocated_pointers_are_read_from_the_directory():
    image = Image(base=HEADER_BASE)
    _relocate(image, _spread(image), LOADED_AT)
    header = parse_pe_header(image.bytes())
    assert relocated_pointers(image.bytes(), header) == [LOADED_AT + rva for rva in _spread(image)]
    assert relocated_pointers(Image().bytes(), parse_pe_header(Image().bytes())) == []  # no directory


def test_relocated_pointers_stop_at_a_broken_block_and_skip_narrow_entries():
    image = Image(base=HEADER_BASE)
    _relocate(image, _spread(image), LOADED_AT, kind=HIGHLOW)  # 4-byte entries in a PE32+ image
    header = parse_pe_header(image.bytes())
    assert relocated_pointers(image.bytes(), header) == []
    image = Image(base=HEADER_BASE)
    at = image.rva[".rdata"]
    image.write(at, struct.pack("<II", 0x1000, 4))  # a block size below 8
    image.directory(DIR_BASERELOC, at, 16)
    assert relocated_pointers(image.bytes(), parse_pe_header(image.bytes())) == []
    image = Image(base=HEADER_BASE)
    image.write(at, struct.pack("<IIH", 0x7FFF0000, 10, (DIR64 << 12)) + bytes(6))  # target outside the image
    image.directory(DIR_BASERELOC, at, 10)
    assert relocated_pointers(image.bytes(), parse_pe_header(image.bytes())) == []


def test_the_base_a_manual_mapper_relocated_to_is_found():
    image = Image(base=HEADER_BASE)  # the headers still say 0x140000000
    _relocate(image, _spread(image), LOADED_AT)
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == LOADED_AT
    assert infer_load_base(image.bytes(), header) == LOADED_AT
    assert infer_load_base(image.bytes(), header, preferred=LOADED_AT) == LOADED_AT


def test_a_consistent_preferred_base_wins():
    image = Image(base=HEADER_BASE)
    _relocate(image, _spread(image), HEADER_BASE)  # relocated for the address in its headers
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == HEADER_BASE
    assert infer_load_base(image.bytes(), header) == HEADER_BASE


def test_too_few_or_scattered_pointers_tell_nothing():
    image = Image(base=HEADER_BASE)
    _relocate(image, _spread(image)[: MIN_INFERENCE_POINTERS - 1], LOADED_AT)
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) is None
    image = Image(base=HEADER_BASE)
    slots = _relocate(image, _spread(image) * 2, LOADED_AT)
    for index, slot in enumerate(slots[::2]):
        image.pointer(slot, 0x1000_0000_0000 * (index + 1))  # half of them point anywhere
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) is None


def test_a_few_stray_pointers_are_tolerated():
    image = Image(base=HEADER_BASE)
    slots = _relocate(image, _spread(image) * 3, LOADED_AT)  # 24 pointers
    image.pointer(slots[0], 0xDEADBEEF)  # one damaged value: 23 of 24 still fit
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == LOADED_AT


def test_ambiguous_bases_give_no_answer():
    image = Image(base=HEADER_BASE, text=0x30000)  # an image larger than 64 KiB
    text = image.rva[".text"]
    # Every pointer targets the middle of .text: shifting the base by 64 KiB fits as well.
    _relocate(image, [text + 0x18000 + 0x10 * index for index in range(10)], LOADED_AT)
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) is None
    assert infer_load_base(image.bytes(), header, preferred=LOADED_AT) == LOADED_AT  # but a fitting guess is kept


def test_page_aligned_bases_are_found_when_no_64k_base_fits():
    loaded = LOADED_AT + 0x3000
    image = Image(base=HEADER_BASE)
    size = parse_pe_header(image.bytes()).size_of_image
    targets = [image.rva[".text"], image.rva[".text"] + 8] + [size - 8 - 8 * index for index in range(8)]
    _relocate(image, targets, loaded)
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == loaded


def test_a_wrong_load_base_keeps_the_relocations_and_says_why():
    image = Image(base=HEADER_BASE)
    _relocate(image, _spread(image) * 2, LOADED_AT)
    result = rebuild_pe(image.bytes(), None, HEADER_BASE, options=RebuildOptions(rebuild_imports=False))
    assert result.inferred_base == LOADED_AT and not result.relocations_stripped
    assert result.relocations.mismatched
    note = next(note for note in result.warnings if note.startswith("the image seems to be loaded at"))
    assert f"loaded at {LOADED_AT:#x}" in note and "the load base is wrong, not the relocation directory" in note
    assert "(the relocations were kept)" in note
    assert not any("relocation directory is unusable" in note for note in result.warnings)
    assert parse_pe_header(result.data).directory(DIR_BASERELOC).is_present
    assert f"Base relocations: kept (they describe the image loaded at {LOADED_AT:#x})" in render_rebuild_markdown(result)
    stripped = rebuild_pe(
        image.bytes(), None, HEADER_BASE, options=RebuildOptions(rebuild_imports=False, relocations=RELOCATIONS_STRIP)
    )
    assert stripped.relocations_stripped and stripped.inferred_base == LOADED_AT
    assert "(the relocations were kept)" not in next(note for note in stripped.warnings if "seems to be" in note)
    kept = rebuild_pe(
        image.bytes(), None, HEADER_BASE, options=RebuildOptions(rebuild_imports=False, relocations=RELOCATIONS_KEEP)
    )
    assert not kept.relocations_stripped
    right = rebuild_pe(image.bytes(), None, LOADED_AT, options=RebuildOptions(rebuild_imports=False))
    assert right.inferred_base is None and right.image_base == LOADED_AT
    assert not any("seems to be loaded" in note for note in right.warnings)


def test_relocations_that_fit_no_base_are_still_removed():
    image = Image(base=HEADER_BASE)
    slots = _relocate(image, _spread(image) * 2, LOADED_AT)
    for index, slot in enumerate(slots):
        image.pointer(slot, 0x1000_0000_0000 * (index + 1))  # garbage: they describe no image
    result = rebuild_pe(image.bytes(), None, HEADER_BASE, options=RebuildOptions(rebuild_imports=False))
    assert result.inferred_base is None and result.relocations_stripped
    assert any("relocation directory is unusable" in note for note in result.warnings)


def test_windows_that_share_a_base_are_merged():
    image = Image(base=HEADER_BASE)
    size = len(image.bytes())
    targets = _spread(image)
    targets.insert(1, image.rva[".text"] + 8)  # 9 pointers into the image ...
    slots = _relocate(image, targets + [targets[0]], LOADED_AT)
    image.pointer(slots[-1], LOADED_AT + targets[0] + size)  # ... and one just past its end
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == LOADED_AT


def test_unaligned_or_too_many_bases_give_no_answer(monkeypatch):
    from pe_rebuilder.core import fixups

    image = Image(base=HEADER_BASE)
    size = len(image.bytes())
    loaded = LOADED_AT + 0x800  # not even page-aligned
    _relocate(image, [0x1] + [size - 2 - index for index in range(8)], loaded)
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) is None
    image = Image(base=HEADER_BASE, text=0x30000)
    text = image.rva[".text"]
    _relocate(image, [text + 0x18000 + 0x10 * index for index in range(10)], LOADED_AT)
    header = parse_pe_header(image.bytes())
    monkeypatch.setattr(fixups, "MAX_BASE_CANDIDATES", 1)
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) is None


def test_a_three_way_tie_is_broken_by_the_function_starts_in_pdata():
    """notepad.exe relocated to L: its pointers fit L, L - 64 KiB and L - 128 KiB
    equally well; only at L do they land on the functions .pdata lists."""
    from pe_rebuilder.core.constants import DIR_EXCEPTION

    image = Image(base=HEADER_BASE, text=0x20000)
    text, rdata = image.rva[".text"], image.rva[".rdata"]
    functions = [text + 0x40 * index for index in range(8)]
    _relocate(image, functions + [text + 0x208, text + 0x300], LOADED_AT)  # all low in the image
    header = parse_pe_header(image.bytes())
    tied = [LOADED_AT - 0x10000 * index for index in range(3)]
    assert all(infer_load_base(image.bytes(), header, preferred=base) == base for base in tied)
    assert infer_load_base(image.bytes(), header, preferred=LOADED_AT + 0x10000) is None  # a three-way tie
    assert infer_load_base(image.bytes(), header, preferred=LOADED_AT - 0x30000) is None
    pdata = rdata + 0x200
    image.write(pdata, b"".join(struct.pack("<III", start, start + 0x40, rdata + 0x300) for start in functions))
    image.directory(DIR_EXCEPTION, pdata, 12 * len(functions))
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == LOADED_AT
    assert infer_load_base(image.bytes(), header) == LOADED_AT
    image.write(pdata, struct.pack("<III", functions[0] + 0x10000, 0, 0) + struct.pack("<III", functions[1] + 0x20000, 0, 0))
    image.directory(DIR_EXCEPTION, pdata, 24)  # one hit at each lower base: still a tie
    assert infer_load_base(image.bytes(), parse_pe_header(image.bytes()), preferred=HEADER_BASE) is None


def test_rebuild_keeps_the_relocations_when_a_tie_is_broken_by_pdata():
    """rebuild_pe at the wrong load base, with the three-way tie that .pdata
    breaks: the base is inferred and the relocations are kept, not stripped."""
    from pe_rebuilder.core.constants import DIR_EXCEPTION

    image = Image(base=HEADER_BASE, text=0x20000)
    text, rdata = image.rva[".text"], image.rva[".rdata"]
    functions = [text + 0x40 * index for index in range(8)]
    _relocate(image, functions + [text + 0x208, text + 0x300], LOADED_AT)
    pdata = rdata + 0x200
    image.write(pdata, b"".join(struct.pack("<III", start, start + 0x40, rdata + 0x300) for start in functions))
    image.directory(DIR_EXCEPTION, pdata, 12 * len(functions))
    result = rebuild_pe(image.bytes(), None, HEADER_BASE, options=RebuildOptions(rebuild_imports=False))
    assert result.inferred_base == LOADED_AT and not result.relocations_stripped
    assert parse_pe_header(result.data).directory(DIR_BASERELOC).is_present
    assert any(note.startswith(f"the image seems to be loaded at {LOADED_AT:#x}") for note in result.warnings)
    assert not any("relocation directory is unusable" in note for note in result.warnings)


# ------------------------------------------- the old algorithm, as a reference


def _reference_pointers(blob: bytes, header: PEHeader) -> list[int]:
    """relocated_pointers as it was first written (no caps needed for small images)."""
    directory = header.directory(DIR_BASERELOC)
    if not directory.is_present:
        return []
    end = min(directory.rva + directory.size, len(blob))
    width = header.pointer_size
    values = []
    position = directory.rva
    while position + 8 <= end:
        page, size = struct.unpack_from("<II", blob, position)
        if size < 8 or size % 2 or position + size > end:
            break
        for index in range((size - 8) // 2):
            entry = struct.unpack_from("<H", blob, position + 8 + 2 * index)[0]
            kind, target = entry >> 12, page + (entry & 0xFFF)
            if kind in (HIGHLOW, DIR64) and {HIGHLOW: 4, DIR64: 8}[kind] >= width and target + width <= len(blob):
                values.append(int.from_bytes(blob[target : target + width], "little"))
        position += size
    return values


def _reference_function_starts(blob: bytes, header: PEHeader) -> frozenset:
    directory = header.directory(DIR_EXCEPTION)
    if not directory.is_present:
        return frozenset()
    stride = 12 if header.machine == MACHINE_AMD64 else 8
    end = min(directory.rva + directory.size, len(blob))
    starts = (struct.unpack_from("<I", blob, at)[0] for at in range(directory.rva, end - 3, stride))
    return frozenset(start for start in starts if 0 < start < len(blob))


def _reference_infer(blob: bytes, header: PEHeader, preferred=None):
    """infer_load_base as it was first written: every candidate base scored
    against every pointer with a linear section lookup (correct, but slow)."""
    from pe_rebuilder.core import fixups

    values = sorted(_reference_pointers(blob, header))
    count = len(values)
    if count < fixups.MIN_INFERENCE_POINTERS:
        return None
    size = len(blob)
    quorum = max(1, int(count * fixups.INFERENCE_QUORUM + 0.999999))

    def inside(base):
        return sum(1 for value in values if base <= value < base + size)

    def plausible(rva):
        return rva == 0 or any(section.vaddr <= rva < section.vaddr + section.virtual_extent for section in header.sections)

    if preferred is not None and inside(preferred) >= quorum:
        return preferred
    best, low, windows = 0, 0, []
    for high in range(count):
        while values[high] - values[low] >= size:
            low += 1
        fitted = high - low + 1
        if fitted > best:
            best, windows = fitted, []
        if fitted == best:
            windows.append((low, high))
    if best < quorum:
        return None
    intervals = []
    for first, last in sorted((max(0, values[high] - size + 1), values[low]) for low, high in windows):
        if intervals and first <= intervals[-1][1] + 1:
            intervals[-1][1] = max(intervals[-1][1], last)
        else:
            intervals.append([first, last])
    for alignment in (0x10000, 0x1000):
        candidates = []
        for first, last in intervals:
            base = last - last % alignment
            while base >= first:
                candidates.append(base)
                if len(candidates) > fixups.MAX_BASE_CANDIDATES:
                    return None
                base -= alignment
        if not candidates:
            continue
        scored = {
            base: sum(1 for value in values if base <= value < base + size and plausible(value - base))
            for base in candidates
        }
        top = max(scored.values())
        winners = sorted(base for base, score in scored.items() if score == top)
        if len(winners) > 1:
            starts = _reference_function_starts(blob, header)
            hits = {base: sum(1 for value in values if value - base in starts) for base in winners}
            most = max(hits.values())
            winners = [base for base in winners if hits[base] == most] if most else winners
        return winners[0] if len(winners) == 1 else None
    return None


def _random_case(rng: random.Random):
    """A small memory image with random (unsorted, overlapping, empty)
    sections, relocated pointers that mostly fit one load base (with
    duplicates, strays and ABSOLUTE padding), and sometimes an exception
    directory whose function starts the pointers may land on."""
    wide = rng.random() < 0.7
    width = 8 if wide else 4
    size = rng.choice((0x8000, 0x10000, 0x14000, 0x20000, 0x28000, 0x30000))
    blob = bytearray(size)
    sections = []
    for index in range(rng.randrange(0, 7)):
        vaddr = rng.choice((0, 0x1000, 0x2000, rng.randrange(0, size + 0x2000)))
        vsize = rng.choice((0, rng.randrange(1, 0x400), rng.randrange(1, size)))
        raw_size = rng.choice((0, rng.randrange(1, size)))
        sections.append(Section(f".s{index}", vaddr, vsize, 0x400, raw_size, 0x40000040))
    if rng.random() < 0.15:
        sections.append(Section(".all", 0, size, 0, size, 0x60000020))
    rng.shuffle(sections)
    anchors = [0] + [section.vaddr for section in sections] + [rng.randrange(0, size) for _ in range(6)]
    starts = sorted({rng.choice(anchors) or 0x10 for _ in range(rng.randrange(0, 12))} | {rng.randrange(1, size)})
    alignment = rng.choice((0x10000, 0x1000, 0x800))
    load = rng.randrange(1, 0x4000) * alignment if wide else rng.randrange(1, 0x700) * alignment
    rvas: list[int] = []
    cluster = rng.random() < 0.5  # pointers low in the image: several aligned bases may fit
    for _ in range(rng.randrange(MIN_INFERENCE_POINTERS - 2, 40)):
        choice = rng.random()
        if choice < 0.35:
            rvas.append(rng.choice(anchors + starts))
        elif choice < 0.45 and rvas:
            rvas.append(rng.choice(rvas))  # a duplicate value
        else:
            rvas.append(rng.randrange(0, 0x3000 if cluster else size))
    values = [(load + rva) & ((1 << (8 * width)) - 1) for rva in rvas]
    for _ in range(rng.choice((0, 0, 1, 3))):
        values.append(rng.getrandbits(8 * width))  # a stray pointer
    page, directory = 0x2000, 0x100
    fmt = "<Q" if wide else "<I"
    entries = []
    for index, value in enumerate(values):
        struct.pack_into(fmt, blob, page + 8 * index, value)
        entries.append(((DIR64 if wide else HIGHLOW) << 12) | (8 * index))
        if rng.random() < 0.1:
            entries.append(entries[-1])  # the same slot twice in a block (legal)
        if rng.random() < 0.1:
            entries.append(0)  # ABSOLUTE padding
    raw = b"".join(struct.pack("<H", entry) for entry in entries)
    blob[directory : directory + 8 + len(raw)] = struct.pack("<II", page, 8 + len(raw)) + raw
    directories = [DataDirectory()] * 16
    directories[DIR_BASERELOC] = DataDirectory(directory, 8 + len(raw))
    if rng.random() < 0.6:
        stride = 12 if wide else 8
        pdata = 0x4000
        for index, start in enumerate(starts):
            struct.pack_into("<I", blob, pdata + stride * index, start)
        directories[DIR_EXCEPTION] = DataDirectory(pdata, stride * len(starts))
    header = PEHeader(
        machine=MACHINE_AMD64 if wide else MACHINE_I386,
        sections=sections,
        entry_point=0,
        image_base=rng.choice((0x140000000, 0x400000)),
        file_alignment=0x200,
        section_alignment=0x1000,
        size_of_image=size,
        data_directories=directories,
        **({} if wide else {"magic": PE32_MAGIC}),
    )
    preferred = rng.choice((None, None, load, load + 0x10000, load - 0x10000, header.image_base))
    return bytes(blob), header, preferred


def test_the_fast_inference_gives_the_old_results():
    """Bisect-based scoring and the bounded tie-break give exactly what the old
    linear scoring gave, on random images built to hit every branch."""
    rng = random.Random(42)
    outcomes = {"none": 0, "base": 0}
    for _ in range(600):
        blob, header, preferred = _random_case(rng)
        assert relocated_pointers(blob, header) == _reference_pointers(blob, header)
        expected = _reference_infer(blob, header, preferred)
        assert infer_load_base(blob, header, preferred=preferred) == expected, (header.sections, preferred)
        outcomes["none" if expected is None else "base"] += 1
    assert outcomes["base"] >= 100 and outcomes["none"] >= 100, outcomes


def test_pointers_that_all_name_one_slot_are_scored_quickly():
    """20,000 relocations of one slot whose value lies outside the preferred
    window: every 64 KiB-aligned base of a 16 MiB window ties.  The old code
    scored each against every pointer with a section walk (about 10 s); this
    must stay far below an algorithmic bound."""
    size = 16 * 1024 * 1024
    blob = bytearray(size)
    preferred = 0x140000000
    value = preferred + 4 * size
    slot = 0x20000
    struct.pack_into("<Q", blob, slot, value)
    entries = struct.pack("<H", (DIR64 << 12) | 0) * 20000
    blob[0x1000 : 0x1000 + 8 + len(entries)] = struct.pack("<II", slot, 8 + len(entries)) + entries
    pdata = 0x100000
    for index in range(100000):  # function starts at odd RVAs: no pointer lands on one
        struct.pack_into("<I", blob, pdata + 12 * index, 0x1001 + 2 * index)
    directories = [DataDirectory()] * 16
    directories[DIR_BASERELOC] = DataDirectory(0x1000, 8 + len(entries))
    directories[DIR_EXCEPTION] = DataDirectory(pdata, 12 * 100000)
    header = PEHeader(
        machine=MACHINE_AMD64,
        sections=[Section(".all", 0x1000, size - 0x1000, 0x1000, size - 0x1000, 0x60000020)],
        entry_point=0,
        image_base=preferred,
        file_alignment=0x200,
        section_alignment=0x1000,
        size_of_image=size,
        data_directories=directories,
    )
    started = time.monotonic()
    assert infer_load_base(bytes(blob), header, preferred=preferred) is None  # 256 aligned bases tie
    if os.environ.get("PE_REBUILDER_PERF"):
        assert time.monotonic() - started < 30


def test_inference_can_be_cancelled():
    image = Image(base=HEADER_BASE)
    _relocate(image, _spread(image), LOADED_AT)
    header = parse_pe_header(image.bytes())
    with pytest.raises(Cancelled):
        infer_load_base(image.bytes(), header, preferred=HEADER_BASE, is_cancelled=lambda: True)
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE, is_cancelled=lambda: False) == LOADED_AT
    # A preferred base that fits is returned before any candidate is scored.
    assert infer_load_base(image.bytes(), header, preferred=LOADED_AT, is_cancelled=lambda: True) == LOADED_AT


def test_a_tie_too_large_to_break_gives_no_answer(monkeypatch):
    from pe_rebuilder.core import fixups

    image = Image(base=HEADER_BASE, text=0x20000)
    text, rdata = image.rva[".text"], image.rva[".rdata"]
    functions = [text + 0x40 * index for index in range(8)]
    _relocate(image, functions + [text + 0x208, text + 0x300], LOADED_AT)
    pdata = rdata + 0x200
    image.write(pdata, b"".join(struct.pack("<III", start, start + 0x40, rdata + 0x300) for start in functions))
    image.directory(DIR_EXCEPTION, pdata, 12 * len(functions))
    header = parse_pe_header(image.bytes())
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == LOADED_AT  # the tie is broken
    monkeypatch.setattr(fixups, "MAX_TIE_BREAK_WORK", 3)  # 3 tied bases x 8 starts is more work than that
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) is None
    monkeypatch.setattr(fixups, "MAX_FUNCTION_STARTS", 1)  # only the first record is read: 3 x 1 fits
    assert infer_load_base(image.bytes(), header, preferred=HEADER_BASE) == LOADED_AT
