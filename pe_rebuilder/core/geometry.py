"""Section geometry rules shared by the layout converter and the writer."""

from __future__ import annotations

from typing import Optional, Sequence

from .constants import MAX_FILE_ALIGNMENT, MAX_SECTION_ALIGNMENT, MIN_FILE_ALIGNMENT, PAGE_SIZE
from .errors import LayoutError, PERebuilderError
from .pe_parser import PEHeader, Section
from .util import align_up, is_power_of_two

__all__ = [
    "check_alignments",
    "check_section_order",
    "is_low_alignment",
    "next_section_rva",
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
    end = align_up(max(header.size_of_headers, 1), alignment)
    for section in items:
        end = max(end, virtual_end(section, alignment))
    return end
