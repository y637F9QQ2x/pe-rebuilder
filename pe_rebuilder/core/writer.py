"""Assemble a PE file from section contents and an optional new import section.

:func:`write_pe` lays the sections out for FileAlignment, appends the import
section (if any) right after the last section in memory, rewrites the section
table and the NT headers and stores a fresh checksum.

What is rewritten in the headers:

* COFF: NumberOfSections, SizeOfOptionalHeader (extended to 16 data directories
  when shorter), and the COFF symbol table pointer/count (cleared: it is a file
  offset that no longer applies).
* Optional header: AddressOfEntryPoint, ImageBase, SizeOfCode,
  SizeOfInitializedData, SizeOfUninitializedData, SizeOfImage, SizeOfHeaders,
  CheckSum, NumberOfRvaAndSizes (16) and the data directories.  DllCharacteristics
  loses FORCE_INTEGRITY (the signature is gone) and, on request, DYNAMIC_BASE.
* Data directories: Security (a file offset to a certificate a memory image does
  not contain) is cleared; with an import section, Import and IAT point to the
  new tables and Bound Import is cleared.  Directories that point into header
  bytes that could not be kept are cleared.
* IAT slots outside the section that holds most of them make their section
  writable (the loader only unprotects the IAT directory while binding); a code
  section is never made writable - such input raises :class:`BuildError`.
* A section whose IAT slots lie in the alignment padding after its VirtualSize
  gets its VirtualSize extended to cover them (its aligned extent is unchanged).
* Debug directory entries get their PointerToRawData recomputed for the new
  layout (0 when the debug data is not mapped).

Everything else in the original header bytes (DOS stub, Rich header, linker and
OS versions, stack and heap sizes, data after the section table) is preserved.
When the section table no longer fits in front of the first section, the data
after the table is dropped and, if needed, the NT headers are moved up to offset
0x40 (dropping the DOS stub).
"""

from __future__ import annotations

import struct
from dataclasses import replace
from typing import Callable, Optional, Sequence, Union

from .byte_reader import Buffer
from .checksum import pe_checksum
from .constants import (
    COFF_HEADER_SIZE,
    DATA_DIRECTORY_SIZE,
    DEBUG_DIRECTORY_ENTRY_SIZE,
    DIR_BOUND_IMPORT,
    DIR_DEBUG,
    DIR_IAT,
    DIR_IMPORT,
    DIR_SECURITY,
    DIRECTORY_NAMES,
    DLLCHAR_DYNAMIC_BASE,
    DLLCHAR_FORCE_INTEGRITY,
    DOS_HEADER_SIZE,
    E_LFANEW_OFFSET,
    FILE_DLL,
    IMAGE_BASE_ALIGNMENT,
    MAX_DEBUG_ENTRIES,
    MAX_IMAGE_SIZE,
    MAX_SECTIONS,
    NT_SIGNATURE,
    NUMBER_OF_DIRECTORY_ENTRIES,
    OPT_BASE_OF_CODE,
    OPT_CHECKSUM,
    OPT_DATA_DIRECTORIES_32,
    OPT_DATA_DIRECTORIES_64,
    OPT_IMAGE_BASE_32,
    OPT_IMAGE_BASE_64,
    OPT_NUMBER_OF_RVA_AND_SIZES_32,
    OPT_NUMBER_OF_RVA_AND_SIZES_64,
    OPT_SECTION_ALIGNMENT,
    OPT_SIZE_OF_CODE,
    OPT_SIZE_OF_IMAGE,
    OPT_SUBSYSTEM,
    PE32_MAGIC,
    PE32_PLUS_MAGIC,
    SCN_CNT_CODE,
    SCN_CNT_INITIALIZED_DATA,
    SCN_CNT_UNINITIALIZED_DATA,
    SCN_MEM_EXECUTE,
    SCN_MEM_READ,
    SCN_MEM_WRITE,
    SECTION_HEADER_SIZE,
)
from .errors import BuildError, LayoutError, ParseError
from .geometry import (
    check_alignments,
    check_section_order,
    is_low_alignment,
    next_section_rva,
    slot_section_finder,
    virtual_end,
)
from .import_builder import ImportTable, describe_import_section
from .pe_parser import DataDirectory, PEHeader, Section, parse_pe_header, standard_optional_header_size
from .util import align_up, is_uint

__all__ = [
    "DEFAULT_IMPORT_SECTION_NAME",
    "IMPORT_SECTION_CHARACTERISTICS",
    "next_section_rva",
    "write_pe",
]

DEFAULT_IMPORT_SECTION_NAME = ".imports"
IMPORT_SECTION_CHARACTERISTICS = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ

_SECTION = struct.Struct("<8sIIIIIIHHI")
_DIRECTORY = struct.Struct("<II")
_COMPACT_E_LFANEW = DOS_HEADER_SIZE

SectionInput = tuple[Buffer, Section]
ImportInput = Union[ImportTable, bytes, bytearray, memoryview, None]


def _encode_section_name(name: object) -> bytes:
    if not isinstance(name, str):
        raise BuildError(f"section name must be a str, not {type(name).__name__}")
    try:
        raw = name.encode("latin-1")
    except UnicodeEncodeError:
        raise BuildError(f"section name {name!r} is not representable in Latin-1") from None
    if len(raw) > 8:
        raise BuildError(f"section name {name!r} is longer than 8 bytes")
    return raw


def _check_sections(sections: Sequence[SectionInput], section_alignment: int) -> list[tuple[bytes, Section]]:
    if isinstance(sections, (str, bytes, bytearray)) or not isinstance(sections, Sequence):
        raise BuildError("sections must be a sequence of (bytes, Section) pairs")
    result = []
    for item in sections:
        if not isinstance(item, tuple) or len(item) != 2:
            raise BuildError("each section must be a (bytes, Section) pair")
        data, section = item
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise BuildError(f"section contents must be bytes, not {type(data).__name__}")
        if not isinstance(section, Section):
            raise BuildError(f"expected Section, not {type(section).__name__}")
        _encode_section_name(section.name)
        for field_name in ("vaddr", "vsize", "characteristics"):
            if not is_uint(getattr(section, field_name), 32):
                raise BuildError(f"section {section.name!r}: {field_name} is not a 32-bit unsigned integer")
        blob = bytes(data)
        if len(blob) > MAX_IMAGE_SIZE:
            raise BuildError(f"section {section.name!r} has {len(blob):#x} bytes; the limit is {MAX_IMAGE_SIZE:#x}")
        vsize = section.vsize if section.vsize else len(blob)
        if len(blob) > align_up(vsize, section_alignment):
            raise BuildError(
                f"section {section.name!r} has {len(blob):#x} bytes of data but a virtual size of {vsize:#x}"
            )
        result.append((blob, replace(section, vsize=vsize)))
    return result


def _check_header_fields(header: PEHeader) -> None:
    for field_name, bits in (
        ("machine", 16),
        ("characteristics", 16),
        ("subsystem", 16),
        ("dll_characteristics", 16),
        ("timestamp", 32),
        ("size_of_headers", 32),
        ("e_lfanew", 32),
        ("size_of_optional_header", 16),
    ):
        if not is_uint(getattr(header, field_name), bits):
            raise BuildError(f"header field {field_name} is not a {bits}-bit unsigned integer")
    if not isinstance(header.raw_headers, (bytes, bytearray)):
        raise BuildError("header.raw_headers must be bytes")
    if not isinstance(header.data_directories, (list, tuple)):
        raise BuildError("header.data_directories must be a list of DataDirectory")
    for index, directory in enumerate(header.data_directories):
        if not isinstance(directory, DataDirectory) or not (is_uint(directory.rva, 32) and is_uint(directory.size, 32)):
            raise BuildError(f"data directory {index} is not a DataDirectory with 32-bit values")


def _check_image_base(image_base: object, magic: int, size_of_image: int, notes: list[str]) -> int:
    limit = 1 << (64 if magic == PE32_PLUS_MAGIC else 32)
    if not is_uint(image_base, 64) or int(image_base) + size_of_image > limit:  # type: ignore[call-overload]
        raise BuildError(f"image base {image_base!r} does not fit a {'PE32+' if magic == PE32_PLUS_MAGIC else 'PE32'} image")
    base = int(image_base)  # type: ignore[call-overload]
    if base % IMAGE_BASE_ALIGNMENT:
        raise BuildError(f"image base {base:#x} is not a multiple of {IMAGE_BASE_ALIGNMENT:#x}")
    if base == 0:
        notes.append("the image base is 0; Windows will have to relocate the image")
    return base


def _resolve_import(
    import_section: ImportInput, expected_rva: int, pointer_size: int
) -> Optional[ImportTable]:
    if import_section is None:
        return None
    if isinstance(import_section, ImportTable):
        table = import_section
    elif isinstance(import_section, (bytes, bytearray, memoryview)):
        if not len(import_section):
            raise BuildError("the import section is empty")
        try:
            table = describe_import_section(import_section, expected_rva, pointer_size)
        except ParseError as exc:
            raise BuildError(
                f"the import section is not an import directory built for RVA {expected_rva:#x}: {exc}"
            ) from None
    else:
        raise BuildError(f"import_section must be bytes or ImportTable, not {type(import_section).__name__}")
    if table.pointer_size != pointer_size:
        raise BuildError(f"the import section uses {table.pointer_size}-byte thunks; the image needs {pointer_size}")
    if table.section_rva != expected_rva:
        raise BuildError(
            f"the import section was built for RVA {table.section_rva:#x} but the next section starts at "
            f"{expected_rva:#x}"
        )
    if not table.data:
        raise BuildError("the import section is empty")
    return table


def _template(header: PEHeader) -> tuple[bytearray, int, int, int]:
    """``(bytes, e_lfanew, SizeOfOptionalHeader, original section table end)``."""
    raw = header.raw_headers
    if raw:
        try:
            parsed = parse_pe_header(raw)
        except ParseError:
            parsed = None
        if (
            parsed is not None
            and parsed.magic == header.magic
            and parsed.e_lfanew == header.e_lfanew
            and parsed.size_of_optional_header == header.size_of_optional_header
        ):
            return bytearray(raw), parsed.e_lfanew, parsed.size_of_optional_header, parsed.section_table_end
    return _synthesize(header)


def _synthesize(header: PEHeader) -> tuple[bytearray, int, int, int]:
    """Minimal headers with the usual linker defaults, for headers built in code."""
    optional_size = standard_optional_header_size(header.magic)
    buffer = bytearray(DOS_HEADER_SIZE + 4 + COFF_HEADER_SIZE + optional_size)
    buffer[0:2] = b"MZ"
    struct.pack_into("<I", buffer, E_LFANEW_OFFSET, DOS_HEADER_SIZE)
    buffer[DOS_HEADER_SIZE : DOS_HEADER_SIZE + 4] = NT_SIGNATURE
    optional = DOS_HEADER_SIZE + 4 + COFF_HEADER_SIZE
    struct.pack_into("<HBB", buffer, optional, header.magic, 14, 0)
    struct.pack_into("<HHHHHH", buffer, optional + 40, 6, 0, 0, 0, 6, 0)
    if header.magic == PE32_PLUS_MAGIC:
        struct.pack_into("<QQQQ", buffer, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    else:
        struct.pack_into("<IIII", buffer, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    return buffer, DOS_HEADER_SIZE, optional_size, len(buffer)


class _HeaderPlan:
    """Where the NT headers and the section table go, and which old header bytes survive."""

    def __init__(
        self,
        template: tuple[bytearray, int, int, int],
        magic: int,
        count: int,
        file_alignment: int,
        limit: int,
        compact: bool,
    ) -> None:
        buffer, e_lfanew, optional_size, original_end = template
        self.source = buffer
        self.source_e_lfanew = e_lfanew
        self.source_optional_size = optional_size
        self.optional_size = max(optional_size, standard_optional_header_size(magic))
        self.compacted = False
        self.e_lfanew = e_lfanew
        self._place(count)
        # Bytes after the original section table (bound imports, for example).
        self.keep_start = max(original_end, self.table_end)
        self.keep_end = max(len(buffer), self.keep_start)
        self.size = align_up(max(self.table_end, self.keep_end), file_alignment)
        if self.size > limit:
            self.keep_start = self.keep_end = self.table_end
            self.size = align_up(self.table_end, file_alignment)
        if self.size > limit and compact and e_lfanew > _COMPACT_E_LFANEW:
            self.compacted = True
            self.e_lfanew = _COMPACT_E_LFANEW
            self._place(count)
            self.keep_start = self.keep_end = self.table_end
            self.size = align_up(self.table_end, file_alignment)
        if self.size > limit:
            raise BuildError(
                f"{count} section headers do not fit in front of the first section at RVA {limit:#x}"
            )

    def _place(self, count: int) -> None:
        self.coff = self.e_lfanew + 4
        self.optional = self.coff + COFF_HEADER_SIZE
        self.table = self.optional + self.optional_size
        self.table_end = self.table + count * SECTION_HEADER_SIZE

    def kept(self, rva: int, size: int) -> bool:
        return self.keep_start <= rva and rva + size <= self.keep_end

    def render(self) -> bytearray:
        out = bytearray(self.size)
        prefix = DOS_HEADER_SIZE if self.compacted else self.source_e_lfanew
        out[:prefix] = self.source[:prefix]
        struct.pack_into("<I", out, E_LFANEW_OFFSET, self.e_lfanew)
        nt = self.source[self.source_e_lfanew : self.source_e_lfanew + 4 + COFF_HEADER_SIZE + self.source_optional_size]
        out[self.e_lfanew : self.e_lfanew + len(nt)] = nt
        if self.keep_end > self.keep_start:
            out[self.keep_start : self.keep_end] = self.source[self.keep_start : self.keep_end]
        return out


def _iat_layout(
    thunks: list[tuple[int, int]],
    sections: list[Section],
    import_index: int,
    pointer_size: int,
    section_alignment: int,
    section_of: Optional[Callable[[int], int]] = None,
) -> tuple[DataDirectory, set[int]]:
    """IAT directory covering the slots of the section holding most of them, and
    the indexes of the other sections that hold slots.  ``section_of`` is a
    :func:`.geometry.slot_section_finder` for ``sections`` (built when absent)."""
    if section_of is None:
        section_of = slot_section_finder(sections, section_alignment, pointer_size)
    by_section: dict[int, list[int]] = {}
    for rva, _ in thunks:
        index = section_of(rva)
        if index < 0:
            raise BuildError(f"IAT slot {rva:#x} does not lie inside a section")
        if index == import_index:
            raise BuildError(f"IAT slot {rva:#x} lies inside the import section")
        by_section.setdefault(index, []).append(rva)
    primary = max(sorted(by_section), key=lambda position: len(by_section[position]))
    slots = by_section[primary]
    first = min(slots)
    directory = DataDirectory(first, max(slots) + pointer_size - first)
    return directory, set(by_section) - {primary}


def _offset_mapper(layout: list[tuple[Section, int, int]]):
    def rva_to_new_offset(rva: int, size: int) -> Optional[int]:
        for section, raw_offset, raw_size in layout:
            if section.vaddr <= rva and rva + size <= section.vaddr + raw_size:
                return raw_offset + (rva - section.vaddr)
        return None

    return rva_to_new_offset


def _fix_debug_directory(
    directory: DataDirectory,
    layout: list[tuple[Section, int, int]],
    buffers: list[bytearray],
    notes: list[str],
) -> None:
    if not directory.is_present:
        return
    count = directory.size // DEBUG_DIRECTORY_ENTRY_SIZE
    if count > MAX_DEBUG_ENTRIES:
        notes.append(f"only the first {MAX_DEBUG_ENTRIES} of {count} debug directory entries were updated")
        count = MAX_DEBUG_ENTRIES
    span = count * DEBUG_DIRECTORY_ENTRY_SIZE
    mapper = _offset_mapper(layout)
    for index, (section, _, _) in enumerate(layout):
        buffer = buffers[index]
        start = directory.rva - section.vaddr
        if section.vaddr <= directory.rva and start + span <= len(buffer):
            break
    else:
        notes.append("the debug directory is not backed by section data and was left unchanged")
        return
    for entry in range(count):
        position = start + entry * DEBUG_DIRECTORY_ENTRY_SIZE
        size_of_data, address, _pointer = struct.unpack_from("<III", buffer, position + 16)
        new_pointer = mapper(address, size_of_data) if address else None
        struct.pack_into("<I", buffer, position + 24, new_pointer or 0)


def write_pe(
    header: PEHeader,
    sections: Sequence[SectionInput],
    import_section: ImportInput,
    oep: int,
    *,
    image_base: Optional[int] = None,
    import_section_name: str = DEFAULT_IMPORT_SECTION_NAME,
    clear_dynamic_base: bool = False,
    compact_headers: bool = True,
    warnings: Optional[list[str]] = None,
) -> bytes:
    """Assemble a PE file.

    * ``header``: the image's headers (alignments, machine, directories, ...).
      Its own section list is ignored; ``sections`` defines the output.
    * ``sections``: ``(contents, Section)`` pairs in ascending address order.
      Contents are the section's file bytes (padded to FileAlignment here); a
      VirtualSize of 0 is replaced by the content length.
    * ``import_section``: ``None``, an :class:`ImportTable` or the bytes of one,
      built for :func:`next_section_rva` of these sections.  It becomes a new
      section named ``import_section_name``; the IAT slots it describes are
      filled with their lookup values.
    * ``oep``: the entry point RVA (0 for a DLL without one).
    * ``image_base``: ImageBase of the output (default: the header's).  For a
      memory dump this is the address the module was loaded at.

    Notes about changes made along the way are appended to ``warnings``.
    Raises :class:`BuildError` or :class:`LayoutError` for invalid input.
    """
    if not isinstance(header, PEHeader):
        raise BuildError(f"expected PEHeader, not {type(header).__name__}")
    notes = warnings if warnings is not None else []
    magic = header.magic
    if magic not in (PE32_MAGIC, PE32_PLUS_MAGIC):
        raise BuildError(f"unsupported optional header magic {magic!r}")
    _check_header_fields(header)
    file_alignment, section_alignment = header.file_alignment, header.section_alignment
    check_alignments(file_alignment, section_alignment)
    low = is_low_alignment(section_alignment)
    pointer_size = header.pointer_size
    items = _check_sections(sections, section_alignment)
    name_bytes = _encode_section_name(import_section_name)
    check_section_order([section for _, section in items], section_alignment)

    table = _resolve_import(
        import_section, next_section_rva(header, [section for _, section in items]), pointer_size
    )
    import_index = -1
    if table is not None:
        import_index = len(items)
        items.append(
            (
                table.data,
                Section(
                    name=name_bytes.decode("latin-1"),
                    vaddr=table.section_rva,
                    vsize=len(table.data),
                    raw_offset=0,
                    raw_size=len(table.data),
                    characteristics=IMPORT_SECTION_CHARACTERISTICS,
                ),
            )
        )
    count = len(items)
    if count > MAX_SECTIONS:
        raise BuildError(f"{count} sections exceed the limit of {MAX_SECTIONS}")
    out_sections = [section for _, section in items]
    buffers = [bytearray(data) for data, _ in items]

    # ---- data directories and IAT slots
    directories = [header.directory(index) for index in range(NUMBER_OF_DIRECTORY_ENTRIES)]
    if directories[DIR_SECURITY].is_present:
        notes.append("the certificate (Security directory) was removed; it is not part of a memory image")
    directories[DIR_SECURITY] = DataDirectory()
    if table is not None:
        if directories[DIR_BOUND_IMPORT].is_present:
            notes.append("the Bound Import directory was cleared")
        directories[DIR_BOUND_IMPORT] = DataDirectory()
        directories[DIR_IMPORT] = DataDirectory(table.directory_rva, table.directory_size)
        directories[DIR_IAT] = DataDirectory()
        thunks = table.thunks
        if thunks:
            section_of = slot_section_finder(out_sections, section_alignment, pointer_size)
            directories[DIR_IAT], writable = _iat_layout(
                thunks, out_sections, import_index, pointer_size, section_alignment, section_of
            )
            slot = struct.Struct("<Q" if pointer_size == 8 else "<I")
            extended: set[str] = set()
            for rva, value in thunks:
                index = section_of(rva)  # found: _iat_layout checked every slot
                buffer = buffers[index]
                relative = rva - out_sections[index].vaddr
                if relative + pointer_size > len(buffer):
                    buffer.extend(bytes(relative + pointer_size - len(buffer)))
                slot.pack_into(buffer, relative, value)
                if relative + pointer_size > out_sections[index].vsize:
                    # A slot in the alignment padding after VirtualSize: the loader maps and
                    # fills it, but the section must cover it.  The slot ends at or below the
                    # aligned end, so the section's aligned extent does not change.
                    out_sections[index] = replace(out_sections[index], vsize=relative + pointer_size)
                    extended.add(out_sections[index].name)
            if extended:
                notes.append(
                    f"the VirtualSize of section(s) {', '.join(sorted(extended))} was extended to cover IAT slots "
                    "in their alignment padding"
                )
            for index in sorted(writable):
                section = out_sections[index]
                if section.characteristics & SCN_MEM_EXECUTE and not section.characteristics & SCN_MEM_WRITE:
                    raise BuildError(
                        f"IAT slots lie in code section {section.name!r} outside the IAT directory; filling them "
                        "would need a writable code section"
                    )
                if not section.characteristics & SCN_MEM_WRITE:
                    out_sections[index] = replace(section, characteristics=section.characteristics | SCN_MEM_WRITE)
                    notes.append(
                        f"section {section.name!r} was made writable so the loader can fill the IAT slots it holds"
                    )

    # ---- headers and raw layout
    first_vaddr = min((section.vaddr for section in out_sections), default=MAX_IMAGE_SIZE)
    plan = _HeaderPlan(_template(header), magic, count, file_alignment, first_vaddr, compact_headers)
    if plan.compacted:
        notes.append("the NT headers were moved to offset 0x40 to make room for the section table")
    layout: list[tuple[Section, int, int]] = []
    position = plan.size
    file_end = plan.size
    for index, section in enumerate(out_sections):
        if low:
            raw_size = align_up(max(section.vsize, len(buffers[index])), file_alignment)
            buffers[index].extend(bytes(raw_size - len(buffers[index])))
            raw_offset = section.vaddr if raw_size else 0
            file_end = max(file_end, raw_offset + raw_size)
        else:
            raw_size = align_up(len(buffers[index]), file_alignment)
            raw_offset = position if raw_size else 0
            position += raw_size
            file_end = position
        layout.append((section, raw_offset, raw_size))
    if file_end > MAX_IMAGE_SIZE:
        raise BuildError(f"the output would be {file_end:#x} bytes; the limit is {MAX_IMAGE_SIZE:#x}")
    size_of_image = align_up(plan.size, section_alignment)
    for section in out_sections:
        size_of_image = max(size_of_image, virtual_end(section, section_alignment))
    if size_of_image > MAX_IMAGE_SIZE:
        raise LayoutError(f"SizeOfImage would be {size_of_image:#x}; the limit is {MAX_IMAGE_SIZE:#x}")
    base = _check_image_base(header.image_base if image_base is None else image_base, magic, size_of_image, notes)

    if not is_uint(oep, 32) or oep >= size_of_image:
        raise BuildError(f"entry point {oep!r} is outside the {size_of_image:#x}-byte image")
    if oep == 0 and not header.characteristics & FILE_DLL:
        notes.append("the entry point is 0, which only makes sense for a DLL")
    elif oep and not any(section.vaddr <= oep < virtual_end(section, section_alignment) for section in out_sections):
        notes.append(f"the entry point {oep:#x} is not inside any section")

    for index, directory in enumerate(directories):
        if index == DIR_SECURITY or not directory.rva or directory.rva >= first_vaddr:
            continue
        if plan.compacted or not plan.kept(directory.rva, directory.size):
            notes.append(f"the {DIRECTORY_NAMES[index]} directory pointed into header bytes that were not kept")
            directories[index] = DataDirectory()
    _fix_debug_directory(directories[DIR_DEBUG], layout, buffers, notes)

    # ---- NT headers
    out = plan.render()
    coff, optional = plan.coff, plan.optional
    struct.pack_into("<HHI", out, coff, header.machine, count, header.timestamp)
    struct.pack_into("<IIHH", out, coff + 8, 0, 0, plan.optional_size, header.characteristics)
    if magic == PE32_PLUS_MAGIC:
        struct.pack_into("<Q", out, optional + OPT_IMAGE_BASE_64, base)
        count_offset, directories_offset = OPT_NUMBER_OF_RVA_AND_SIZES_64, OPT_DATA_DIRECTORIES_64
    else:
        struct.pack_into("<I", out, optional + OPT_IMAGE_BASE_32, base)
        count_offset, directories_offset = OPT_NUMBER_OF_RVA_AND_SIZES_32, OPT_DATA_DIRECTORIES_32
    struct.pack_into("<H", out, optional, magic)
    code = sum(raw for section, _, raw in layout if section.characteristics & SCN_CNT_CODE)
    initialized = sum(raw for section, _, raw in layout if section.characteristics & SCN_CNT_INITIALIZED_DATA)
    uninitialized = sum(
        align_up(section.vsize, file_alignment)
        for section in out_sections
        if section.characteristics & SCN_CNT_UNINITIALIZED_DATA
    )
    struct.pack_into(
        "<IIII",
        out,
        optional + OPT_SIZE_OF_CODE,
        code & 0xFFFFFFFF,
        initialized & 0xFFFFFFFF,
        uninitialized & 0xFFFFFFFF,
        oep,
    )
    first_code = next((section.vaddr for section in out_sections if section.characteristics & SCN_CNT_CODE), None)
    if first_code is not None:
        struct.pack_into("<I", out, optional + OPT_BASE_OF_CODE, first_code)
    struct.pack_into("<II", out, optional + OPT_SECTION_ALIGNMENT, section_alignment, file_alignment)
    struct.pack_into("<III", out, optional + OPT_SIZE_OF_IMAGE, size_of_image, plan.size, 0)
    dll_characteristics = header.dll_characteristics & 0xFFFF
    if dll_characteristics & DLLCHAR_FORCE_INTEGRITY:
        notes.append("FORCE_INTEGRITY was cleared because the rebuilt file is not signed")
        dll_characteristics &= ~DLLCHAR_FORCE_INTEGRITY
    if clear_dynamic_base and dll_characteristics & DLLCHAR_DYNAMIC_BASE:
        dll_characteristics &= ~DLLCHAR_DYNAMIC_BASE
    struct.pack_into("<HH", out, optional + OPT_SUBSYSTEM, header.subsystem & 0xFFFF, dll_characteristics)
    struct.pack_into("<I", out, optional + count_offset, NUMBER_OF_DIRECTORY_ENTRIES)
    for index, directory in enumerate(directories):
        if not (is_uint(directory.rva, 32) and is_uint(directory.size, 32)):
            raise BuildError(f"the {DIRECTORY_NAMES[index]} directory has out-of-range values")
        _DIRECTORY.pack_into(out, optional + directories_offset + index * DATA_DIRECTORY_SIZE, directory.rva, directory.size)
    for index, (section, raw_offset, raw_size) in enumerate(layout):
        _SECTION.pack_into(
            out,
            plan.table + index * SECTION_HEADER_SIZE,
            _encode_section_name(section.name),
            section.vsize,
            section.vaddr,
            raw_size,
            raw_offset,
            0,
            0,
            0,
            0,
            section.characteristics,
        )

    # ---- file
    image = bytearray(file_end)
    image[: len(out)] = out
    for buffer, (_, raw_offset, raw_size) in zip(buffers, layout):
        if raw_size:
            image[raw_offset : raw_offset + len(buffer)] = buffer
    checksum_offset = optional + OPT_CHECKSUM
    struct.pack_into("<I", image, checksum_offset, pe_checksum(image, checksum_offset))
    return bytes(image)
