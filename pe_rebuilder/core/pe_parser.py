"""Parse the DOS header, NT headers and section table of a PE image.

The parser accepts both layouts: in a file and in a memory image the headers start
at offset 0.  Structural problems (truncation, bad signatures, unsupported optional
header, too many sections) raise :class:`ParseError`; header *values* such as the
alignments are reported as found, because a memory image may carry damaged fields
that the caller wants to repair (see :mod:`.rebuild`).
"""

from __future__ import annotations

import functools
import struct
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from typing import Optional

from .byte_reader import Buffer, ByteReader
from .constants import (
    COFF_HEADER_SIZE,
    DATA_DIRECTORY_SIZE,
    DOS_HEADER_SIZE,
    DOS_SIGNATURE,
    E_LFANEW_OFFSET,
    FILE_DLL,
    MACHINE_NAMES,
    MAX_HEADERS_SIZE,
    MAX_SECTIONS,
    NT_SIGNATURE,
    NUMBER_OF_DIRECTORY_ENTRIES,
    OPT_ADDRESS_OF_ENTRY_POINT,
    OPT_CHECKSUM,
    OPT_DATA_DIRECTORIES_32,
    OPT_DATA_DIRECTORIES_64,
    OPT_DLL_CHARACTERISTICS,
    OPT_FILE_ALIGNMENT,
    OPT_IMAGE_BASE_32,
    OPT_IMAGE_BASE_64,
    OPT_NUMBER_OF_RVA_AND_SIZES_32,
    OPT_NUMBER_OF_RVA_AND_SIZES_64,
    OPT_SECTION_ALIGNMENT,
    OPT_SIZE_OF_HEADERS,
    OPT_SIZE_OF_IMAGE,
    OPT_SUBSYSTEM,
    OPTIONAL_HEADER_SIZE_32,
    OPTIONAL_HEADER_SIZE_64,
    PE32_MAGIC,
    PE32_PLUS_MAGIC,
    SECTION_HEADER_SIZE,
    SECTOR_SIZE,
)
from .errors import ParseError

__all__ = [
    "DataDirectory",
    "PEHeader",
    "Section",
    "effective_raw_offset",
    "parse_pe_header",
    "rva_to_offset",
    "standard_optional_header_size",
]

_COFF = struct.Struct("<HHIIIHH")
_SECTION = struct.Struct("<8sIIIIIIHHI")
_DIRECTORY = struct.Struct("<II")


@dataclass(frozen=True)
class Section:
    """One section header.

    ``name`` is the 8-byte name field decoded as Latin-1 with trailing NULs
    removed, so ``name_bytes`` reproduces the original field contents.
    """

    name: str
    vaddr: int
    vsize: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def virtual_extent(self) -> int:
        """Bytes the section covers in memory before alignment: VirtualSize, or
        SizeOfRawData when VirtualSize is 0 (the Windows loader does the same)."""
        return self.vsize if self.vsize else self.raw_size

    @property
    def name_bytes(self) -> bytes:
        return self.name.encode("latin-1", errors="replace")

    def contains_rva(self, rva: int) -> bool:
        return self.vaddr <= rva < self.vaddr + self.virtual_extent


@dataclass(frozen=True)
class DataDirectory:
    """An ``IMAGE_DATA_DIRECTORY`` entry (``rva`` is a file offset for Security)."""

    rva: int = 0
    size: int = 0

    @property
    def is_present(self) -> bool:
        return self.rva != 0 and self.size != 0


@dataclass(frozen=True)
class PEHeader:
    """The parts of the PE headers the rebuilder reads and rewrites.

    ``raw_headers`` keeps a copy of the original header bytes (DOS header, stub,
    NT headers, section table and whatever follows up to SizeOfHeaders) so the
    writer can preserve fields that are not modelled here.
    """

    machine: int
    sections: list[Section]
    entry_point: int
    image_base: int
    file_alignment: int
    section_alignment: int
    size_of_image: int
    magic: int = PE32_PLUS_MAGIC
    size_of_headers: int = 0
    e_lfanew: int = DOS_HEADER_SIZE
    size_of_optional_header: int = OPTIONAL_HEADER_SIZE_64
    number_of_rva_and_sizes: int = NUMBER_OF_DIRECTORY_ENTRIES
    data_directories: list[DataDirectory] = field(default_factory=list)
    characteristics: int = 0
    dll_characteristics: int = 0
    subsystem: int = 0
    checksum: int = 0
    timestamp: int = 0
    raw_headers: bytes = field(default=b"", repr=False)

    @property
    def is_pe32_plus(self) -> bool:
        return self.magic == PE32_PLUS_MAGIC

    @property
    def pointer_size(self) -> int:
        return 8 if self.magic == PE32_PLUS_MAGIC else 4

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & FILE_DLL)

    @property
    def machine_name(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"{self.machine:#06x}")

    @property
    def optional_header_offset(self) -> int:
        return self.e_lfanew + 4 + COFF_HEADER_SIZE

    @property
    def section_table_offset(self) -> int:
        return self.optional_header_offset + self.size_of_optional_header

    @property
    def section_table_end(self) -> int:
        return self.section_table_offset + SECTION_HEADER_SIZE * len(self.sections)

    @property
    def checksum_offset(self) -> int:
        return self.optional_header_offset + OPT_CHECKSUM

    def directory(self, index: int) -> DataDirectory:
        """Data directory ``index``, or an empty one when the header has fewer."""
        if 0 <= index < len(self.data_directories):
            return self.data_directories[index]
        return DataDirectory()

    @functools.cached_property
    def _section_lookup(self) -> tuple[tuple[int, ...], tuple[Optional[Section], ...]]:
        """``(bounds, owners)``: the sorted start and end RVAs of the sections'
        virtual extents, and for each bound the first section in table order
        that contains it (None for none).  Every RVA of ``[bounds[i],
        bounds[i + 1])`` lies in the same sections, so ``owners[i]`` answers for
        all of them.  Built once per header (a frozen dataclass: ``replace``
        makes a new header with a fresh index)."""
        points: set[int] = set()
        for section in self.sections:
            if section.virtual_extent > 0:
                points.add(section.vaddr)
                points.add(section.vaddr + section.virtual_extent)
        bounds = sorted(points)
        owners: list[Optional[Section]] = [None] * len(bounds)
        # next_free[i]: the first index >= i whose owner is not decided yet
        # (len(bounds) - 1, the largest end, never has one).
        next_free = list(range(len(bounds)))

        def free(index: int) -> int:
            root = index
            while next_free[root] != root:
                root = next_free[root]
            while next_free[index] != root:
                next_free[index], index = root, next_free[index]
            return root

        for section in self.sections:  # table order: the first section wins
            if section.virtual_extent <= 0:
                continue
            index = free(bisect_left(bounds, section.vaddr))
            stop = bisect_left(bounds, section.vaddr + section.virtual_extent)
            while index < stop:
                owners[index] = section
                next_free[index] = index + 1
                index = free(index + 1)
        return tuple(bounds), tuple(owners)

    def section_for_rva(self, rva: int) -> Optional[Section]:
        """The first section (in table order) whose virtual extent contains ``rva``."""
        bounds, owners = self._section_lookup
        index = bisect_right(bounds, rva) - 1
        return owners[index] if 0 <= index < len(owners) else None


def parse_pe_header(data: Buffer) -> PEHeader:
    """Parse the headers at the start of ``data`` (file or memory layout).

    Raises :class:`ParseError` for truncated or malformed headers, an unsupported
    optional header (only PE32 and PE32+ are handled) or more than
    ``MAX_SECTIONS`` sections.
    """
    reader = ByteReader(data)
    if len(reader) < DOS_HEADER_SIZE:
        raise ParseError(f"{len(reader)} bytes are too few for a DOS header")
    if reader.bytes_at(0, 2) != DOS_SIGNATURE:
        raise ParseError("missing MZ signature")
    e_lfanew = reader.u32(E_LFANEW_OFFSET)
    if e_lfanew > MAX_HEADERS_SIZE:
        raise ParseError(f"e_lfanew {e_lfanew:#x} is beyond the {MAX_HEADERS_SIZE:#x}-byte header limit")
    if not reader.contains(e_lfanew, 4 + COFF_HEADER_SIZE):
        raise ParseError("the NT headers are truncated")
    if reader.bytes_at(e_lfanew, 4) != NT_SIGNATURE:
        raise ParseError("missing PE signature")

    coff = e_lfanew + 4
    machine, section_count, timestamp, _symbols, _symbol_count, optional_size, characteristics = reader.unpack(
        _COFF, coff
    )
    if section_count > MAX_SECTIONS:
        raise ParseError(f"{section_count} sections exceed the limit of {MAX_SECTIONS}")

    optional = coff + COFF_HEADER_SIZE
    if not reader.contains(optional, 2):
        raise ParseError("the optional header is truncated")
    magic = reader.u16(optional)
    if magic == PE32_MAGIC:
        directories_rel, count_rel = OPT_DATA_DIRECTORIES_32, OPT_NUMBER_OF_RVA_AND_SIZES_32
    elif magic == PE32_PLUS_MAGIC:
        directories_rel, count_rel = OPT_DATA_DIRECTORIES_64, OPT_NUMBER_OF_RVA_AND_SIZES_64
    else:
        raise ParseError(f"unsupported optional header magic {magic:#x}")
    if optional_size < directories_rel:
        raise ParseError(
            f"SizeOfOptionalHeader {optional_size:#x} is smaller than the {directories_rel:#x}-byte fixed part"
        )
    if not reader.contains(optional, directories_rel):
        raise ParseError("the optional header is truncated")

    entry_point = reader.u32(optional + OPT_ADDRESS_OF_ENTRY_POINT)
    if magic == PE32_MAGIC:
        image_base = reader.u32(optional + OPT_IMAGE_BASE_32)
    else:
        image_base = reader.u64(optional + OPT_IMAGE_BASE_64)
    section_alignment = reader.u32(optional + OPT_SECTION_ALIGNMENT)
    file_alignment = reader.u32(optional + OPT_FILE_ALIGNMENT)
    size_of_image = reader.u32(optional + OPT_SIZE_OF_IMAGE)
    size_of_headers = reader.u32(optional + OPT_SIZE_OF_HEADERS)
    checksum = reader.u32(optional + OPT_CHECKSUM)
    subsystem = reader.u16(optional + OPT_SUBSYSTEM)
    dll_characteristics = reader.u16(optional + OPT_DLL_CHARACTERISTICS)
    rva_count = reader.u32(optional + count_rel)

    table = optional + optional_size
    if not reader.contains(table, section_count * SECTION_HEADER_SIZE):
        raise ParseError("the section table is truncated")

    available = (optional_size - directories_rel) // DATA_DIRECTORY_SIZE
    directory_count = min(rva_count, NUMBER_OF_DIRECTORY_ENTRIES, available)
    directories = [
        DataDirectory(*reader.unpack(_DIRECTORY, optional + directories_rel + index * DATA_DIRECTORY_SIZE))
        for index in range(directory_count)
    ]

    sections = []
    for index in range(section_count):
        name, vsize, vaddr, raw_size, raw_offset, _rel, _lines, _nrel, _nlines, flags = reader.unpack(
            _SECTION, table + index * SECTION_HEADER_SIZE
        )
        sections.append(
            Section(
                name=name.rstrip(b"\x00").decode("latin-1"),
                vaddr=vaddr,
                vsize=vsize,
                raw_offset=raw_offset,
                raw_size=raw_size,
                characteristics=flags,
            )
        )

    table_end = table + section_count * SECTION_HEADER_SIZE
    header_end = max(table_end, min(size_of_headers, len(reader), MAX_HEADERS_SIZE))
    return PEHeader(
        machine=machine,
        sections=sections,
        entry_point=entry_point,
        image_base=image_base,
        file_alignment=file_alignment,
        section_alignment=section_alignment,
        size_of_image=size_of_image,
        magic=magic,
        size_of_headers=size_of_headers,
        e_lfanew=e_lfanew,
        size_of_optional_header=optional_size,
        number_of_rva_and_sizes=rva_count,
        data_directories=directories,
        characteristics=characteristics,
        dll_characteristics=dll_characteristics,
        subsystem=subsystem,
        checksum=checksum,
        timestamp=timestamp,
        raw_headers=reader.bytes_at(0, header_end),
    )


def standard_optional_header_size(magic: int) -> int:
    """SizeOfOptionalHeader with all 16 data directories for ``magic``."""
    return OPTIONAL_HEADER_SIZE_64 if magic == PE32_PLUS_MAGIC else OPTIONAL_HEADER_SIZE_32


def effective_raw_offset(section: Section, file_alignment: int) -> int:
    """PointerToRawData as the Windows loader uses it: rounded down to a multiple
    of 0x200 when FileAlignment is at least 0x200."""
    if file_alignment >= SECTOR_SIZE:
        return section.raw_offset & ~(SECTOR_SIZE - 1)
    return section.raw_offset


def rva_to_offset(header: PEHeader, rva: int) -> Optional[int]:
    """File offset holding the byte at ``rva`` in a file laid out as ``header``
    describes, or None when no file data backs that RVA (zero-filled memory,
    gaps, or out of range)."""
    if not isinstance(rva, int) or rva < 0:
        return None
    for section in header.sections:
        if section.contains_rva(rva):
            delta = rva - section.vaddr
            if delta < section.raw_size:
                return effective_raw_offset(section, header.file_alignment) + delta
            return None
    if rva < header.size_of_headers:
        return rva
    return None
