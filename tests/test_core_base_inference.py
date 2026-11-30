"""Inferring the address an image was relocated to from its relocated pointers."""

from __future__ import annotations

import struct

from _images import Image
from pe_rebuilder.core.constants import DIR_BASERELOC
from pe_rebuilder.core.fixups import MIN_INFERENCE_POINTERS, infer_load_base, relocated_pointers
from pe_rebuilder.core.pe_parser import parse_pe_header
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
