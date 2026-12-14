"""Convert between the file layout and the memory (mapped) layout of a PE image.

* :func:`map_pe` lays a file out the way the loader maps it: headers at RVA 0 and
  every section's raw data at its virtual address, zero-filled up to SizeOfImage.
* :func:`unmap_sections` cuts the sections of a memory image back out, one blob
  per section covering its virtual size, ready for :func:`.writer.write_pe`.
* :func:`unmap_pe` does both steps of a dump-to-file conversion: section raw
  offsets and sizes are recomputed for FileAlignment, and SizeOfImage,
  SizeOfHeaders, the section table and the checksum are rewritten.
"""

from __future__ import annotations

from typing import Optional

from .byte_reader import Buffer
from .constants import MAX_IMAGE_SIZE
from .errors import LayoutError
from .geometry import check_alignments, check_section_order, is_low_alignment, virtual_end
from .pe_parser import PEHeader, Section, effective_raw_offset, parse_pe_header
from .util import align_up, is_power_of_two
from .writer import write_pe

__all__ = ["image_size", "map_pe", "unmap_pe", "unmap_sections"]


def image_size(header: PEHeader) -> int:
    """Size of the memory image: SizeOfImage, or more when sections extend past it."""
    alignment = header.section_alignment
    if not is_power_of_two(alignment):
        raise LayoutError(f"SectionAlignment {alignment!r} is not a power of two")
    end = max(header.size_of_image, align_up(max(header.size_of_headers, 1), alignment))
    for section in header.sections:
        end = max(end, virtual_end(section, alignment))
    return align_up(end, alignment)


def map_pe(data: Buffer, header: Optional[PEHeader] = None) -> bytes:
    """Memory image of the PE file ``data``.

    The headers (SizeOfHeaders bytes) go to RVA 0.  Each section receives
    ``min(SizeOfRawData, aligned virtual size)`` bytes from its PointerToRawData
    (rounded down to 0x200 like the loader does) and zeros after that.  Raises
    :class:`LayoutError` for invalid alignments or an image above
    ``MAX_IMAGE_SIZE``.
    """
    blob = bytes(data)
    if header is None:
        header = parse_pe_header(blob)
    check_alignments(header.file_alignment, header.section_alignment)
    size = image_size(header)
    if size > MAX_IMAGE_SIZE:
        raise LayoutError(f"the image needs {size:#x} bytes; the limit is {MAX_IMAGE_SIZE:#x}")
    image = bytearray(size)
    headers = min(header.size_of_headers, len(blob), size)
    image[:headers] = blob[:headers]
    for section in header.sections:
        span = align_up(section.virtual_extent, header.section_alignment)
        offset = effective_raw_offset(section, header.file_alignment)
        count = min(section.raw_size, span, max(0, len(blob) - offset), size - section.vaddr)
        if count > 0:
            image[section.vaddr : section.vaddr + count] = blob[offset : offset + count]
    return bytes(image)


def _tail_extent(blob: bytes, header: PEHeader, section: Section, extent: int) -> int:
    """Extent that also covers non-zero bytes the image holds between the end of
    the section's virtual size and the end of its last page (capped at the next
    section and the end of the image)."""
    aligned_end = section.vaddr + align_up(extent, header.section_alignment)
    following = [other.vaddr for other in header.sections if other.vaddr > section.vaddr]
    limit = min([aligned_end, len(blob)] + following)
    tail = blob[section.vaddr + extent : limit]
    used = len(tail.rstrip(b"\x00"))
    return extent + used


def unmap_sections(
    mapped_data: Buffer,
    header: PEHeader,
    *,
    trim_trailing_zeros: bool = False,
    extend_virtual_size: bool = False,
    warnings: Optional[list[str]] = None,
) -> list[tuple[bytes, Section]]:
    """Cut each section of ``header`` out of the memory image ``mapped_data``.

    A section's contents are the bytes from its RVA over its virtual extent
    (VirtualSize, or SizeOfRawData when VirtualSize is 0); bytes beyond the end
    of ``mapped_data`` read as zeros.  With ``trim_trailing_zeros`` trailing
    zero bytes are dropped, since the loader zero-fills the rest of a section
    anyway (ignored for images with SectionAlignment below the page size, whose
    file layout must match the memory layout).

    With ``extend_virtual_size``, a section whose last page holds non-zero bytes
    after its VirtualSize (data a packer or the program wrote there) keeps them:
    its VirtualSize grows to the last non-zero byte and a note is added to
    ``warnings``.

    The returned sections carry an explicit VirtualSize; their ``raw_offset`` is
    0 and ``raw_size`` the content length - :func:`.writer.write_pe` assigns the
    final, aligned file layout.
    """
    blob = bytes(mapped_data)
    check_alignments(header.file_alignment, header.section_alignment)
    # write_pe rejects these sections anyway: do it before copying each one.
    check_section_order(header.sections, header.section_alignment)
    low = is_low_alignment(header.section_alignment)
    trim = trim_trailing_zeros and not low
    result = []
    for section in header.sections:
        extent = section.virtual_extent
        if section.vaddr + extent > MAX_IMAGE_SIZE:
            raise LayoutError(
                f"section {section.name!r} ends at RVA {section.vaddr + extent:#x}, beyond the "
                f"{MAX_IMAGE_SIZE:#x}-byte image limit"
            )
        if extend_virtual_size and not low and extent:
            longer = _tail_extent(blob, header, section, extent)
            if longer > extent:
                if warnings is not None:
                    warnings.append(
                        f"section {section.name!r}: {longer - extent:#x} non-zero bytes follow its VirtualSize "
                        f"in memory; VirtualSize extended from {extent:#x} to {longer:#x}"
                    )
                extent = longer
        content = blob[section.vaddr : section.vaddr + extent]
        if len(content) < extent:
            content += bytes(extent - len(content))
        if trim:
            content = content.rstrip(b"\x00")
        result.append(
            (
                content,
                Section(
                    name=section.name,
                    vaddr=section.vaddr,
                    vsize=extent,
                    raw_offset=0,
                    raw_size=len(content),
                    characteristics=section.characteristics,
                ),
            )
        )
    return result


def unmap_pe(
    mapped_data: Buffer,
    header: Optional[PEHeader] = None,
    *,
    trim_trailing_zeros: bool = False,
    entry_point: Optional[int] = None,
    warnings: Optional[list[str]] = None,
) -> bytes:
    """Convert the memory image ``mapped_data`` into a PE file.

    ``header`` defaults to the headers found at the start of the image.  The
    entry point defaults to the header's.  The import directory is kept as it
    is; see :func:`.rebuild.rebuild_pe` to rebuild it from the IAT.
    """
    if header is None:
        header = parse_pe_header(mapped_data)
    sections = unmap_sections(mapped_data, header, trim_trailing_zeros=trim_trailing_zeros)
    oep = header.entry_point if entry_point is None else entry_point
    return write_pe(header, sections, None, oep, warnings=warnings)
