"""Section geometry: the slot-to-section lookup used by the IAT placement and
the writer."""

from __future__ import annotations

import random

from pe_rebuilder.core.geometry import slot_section_finder, virtual_end
from test_core_pe_parser import probe_rvas, random_sections


def _linear(sections, alignment, size, rva):
    """The lookup as the placement and the writer first wrote it."""
    return next(
        (
            position
            for position, section in enumerate(sections)
            if section.vaddr <= rva and rva + size <= virtual_end(section, alignment)
        ),
        -1,
    )


def test_slot_lookup_equals_the_linear_scan():
    """First section in table order whose aligned extent holds the whole slot,
    for unsorted, overlapping and empty sections and low alignments."""
    rng = random.Random(42)
    for _ in range(2000):
        sections = random_sections(rng)
        alignment = rng.choice((0x1000, 0x1000, 0x200, 0x10, 1, 0x10000))
        size = rng.choice((4, 8))
        find = slot_section_finder(sections, alignment, size)
        rvas = set(probe_rvas(rng, sections))
        for section in sections:
            end = virtual_end(section, alignment)
            rvas.update((end - size - 1, end - size, end - size + 1))
        for rva in sorted(rvas):
            assert find(rva) == _linear(sections, alignment, size, rva), (sections, alignment, size, rva)


def test_slot_lookup_of_an_empty_table():
    find = slot_section_finder([], 0x1000, 8)
    assert find(0) == -1 and find(0x1000) == -1
