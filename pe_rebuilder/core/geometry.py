"""Section geometry rules shared by the layout converter and the writer."""

from __future__ import annotations

from bisect import bisect_right
from typing import Callable, Optional, Sequence

from .constants import MAX_FILE_ALIGNMENT, MAX_SECTION_ALIGNMENT, MIN_FILE_ALIGNMENT, PAGE_SIZE
from .errors import LayoutError, PERebuilderError
from .pe_parser import PEHeader, Section
from .util import align_up, is_power_of_two

__all__ = [
    "check_alignments",
    "check_section_order",
    "is_low_alignment",
    "next_section_rva",
    "slot_section_finder",
    "virtual_end",
]


def is_low_alignment(section_alignment: int) -> bool:
    """Images with SectionAlignment below the page size are mapped flat: the
    file layout must equal the memory layout."""
    return section_alignment < PAGE_SIZE


def check_alignments(
    file_alignment: int, section_alignment: int, error: type[PERebuilderError] = LayoutError
) -> None:
    """Raise ``error`` unless the alignments are acceptable to the Windows loader.

    Both must be powers of two.  With SectionAlignment of at least a page,
    FileAlignment must be between 0x200 and SectionAlignment (and at most
    0x10000); with a smaller SectionAlignment both must be equal.
    """
    if not is_power_of_two(section_alignment) or section_alignment > MAX_SECTION_ALIGNMENT:
        raise error(f"SectionAlignment {section_alignment!r} is not a power of two up to {MAX_SECTION_ALIGNMENT:#x}")
    if not is_power_of_two(file_alignment) or file_alignment > MAX_FILE_ALIGNMENT:
        raise error(f"FileAlignment {file_alignment!r} is not a power of two up to {MAX_FILE_ALIGNMENT:#x}")
    if is_low_alignment(section_alignment):
        if file_alignment != section_alignment:
            raise error(
                f"FileAlignment {file_alignment:#x} must equal SectionAlignment {section_alignment:#x} "
                "when SectionAlignment is below the page size"
            )
    elif not MIN_FILE_ALIGNMENT <= file_alignment <= section_alignment:
        raise error(
            f"FileAlignment {file_alignment:#x} must be between {MIN_FILE_ALIGNMENT:#x} and "
            f"SectionAlignment {section_alignment:#x}"
        )


def virtual_end(section: Section, section_alignment: int) -> int:
    """First RVA after the section's aligned virtual extent."""
    return section.vaddr + align_up(section.virtual_extent, section_alignment)


def slot_section_finder(sections: Sequence[Section], section_alignment: int, size: int) -> Callable[[int], int]:
    """``find(rva)``: the index of the first section (in table order) with
    ``vaddr <= rva`` and ``rva + size <= virtual_end(section, section_alignment)``
    - the section whose aligned extent holds a ``size``-byte slot at ``rva`` -
    or -1 when there is none.

    The table of elementary ``[vaddr, virtual end)`` intervals is built once, so
    each lookup is a binary search instead of a walk over every section; the
    result is the same for unsorted and overlapping section tables."""
    ends = [virtual_end(section, section_alignment) for section in sections]
    points: set[int] = set()
    for section, end in zip(sections, ends):
        if end > section.vaddr:
            points.add(section.vaddr)
            points.add(end)
    bounds = sorted(points)
    covering: list[list[int]] = [[] for _ in bounds]
    for index, (section, end) in enumerate(zip(sections, ends)):  # table order
        if end <= section.vaddr:
            continue
        first = bisect_right(bounds, section.vaddr) - 1
        stop = bisect_right(bounds, end) - 1
        for position in range(first, stop):
            covering[position].append(index)
    table = tuple(tuple(indexes) for indexes in covering)

    def find(rva: int) -> int:
        position = bisect_right(bounds, rva) - 1
        if position < 0:
            return -1
        limit = rva + size
        for index in table[position]:
            if ends[index] >= limit:
                return index
        return -1

    return find


def check_section_order(
    sections: Sequence[Section], section_alignment: int, error: type[PERebuilderError] = LayoutError
) -> None:
    """Sections must be sorted by address, aligned and must not overlap in memory."""
    previous: Optional[Section] = None
    for section in sections:
        if section.vaddr % section_alignment:
            raise error(
                f"section {section.name!r} starts at RVA {section.vaddr:#x}, which is not aligned to "
                f"{section_alignment:#x}"
            )
        if previous is not None and section.vaddr < virtual_end(previous, section_alignment):
            raise error(
                f"section {section.name!r} at RVA {section.vaddr:#x} overlaps or precedes section "
                f"{previous.name!r} ({previous.vaddr:#x}-{virtual_end(previous, section_alignment):#x})"
            )
        previous = section


def next_section_rva(header: PEHeader, sections: Optional[Sequence[Section]] = None) -> int:
    """RVA where a section appended after ``sections`` (default: the header's) starts."""
    alignment = header.section_alignment
    if not is_power_of_two(alignment):
        raise LayoutError(f"SectionAlignment {alignment!r} is not a power of two")
    items = header.sections if sections is None else sections
    headers = header.size_of_headers
    if items:
        # The headers end where the first section starts: an in-memory
        # SizeOfHeaders past that is damaged and no longer used by anything.
        headers = min(headers, min(section.vaddr for section in items))
    end = align_up(max(headers, 1), alignment)
    for section in items:
        end = max(end, virtual_end(section, alignment))
    return end
