"""Build and parse import directories.

:func:`build_import_table` turns IAT entries found in a memory image into the
contents of a new section that holds

* the ``IMAGE_IMPORT_DESCRIPTOR`` array (terminated by an all-zero descriptor),
* one Import Lookup Table (``OriginalFirstThunk``) per descriptor,
* the ``IMAGE_IMPORT_BY_NAME`` hint/name entries (WORD aligned; the hint is the
  entry's :attr:`~.models.IATEntry.hint`, the index of the name in the
  exporting module's name table, as a linker writes it), and
* the DLL name strings,

padded to ``alignment``.  Each descriptor's ``FirstThunk`` is the RVA of the
*original* IAT slots, because the program's code refers to those slots.  The
loader fills them from the lookup tables, so the IAT itself does not need NULL
separators.  :attr:`ImportTable.thunks` lists the values the writer stores in the
IAT slots of the output file (the same values as the lookup tables, as a linker
would emit them).

Adjacent slots (``rva`` exactly one pointer apart) of the same module share a
descriptor.  Module names are compared case-insensitively; a descriptor uses the
spelling of its first entry and descriptors of one DLL share one name string.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional, Sequence

from .byte_reader import Buffer
from .constants import (
    DIR_IMPORT,
    IMPORT_DESCRIPTOR_SIZE,
    MAX_DLL_NAME_LENGTH,
    MAX_IMPORT_DESCRIPTORS,
    MAX_IMPORT_ENTRIES,
    MAX_NAME_LENGTH,
    MAX_THUNK_RVA,
    ORDINAL_FLAG32,
    ORDINAL_FLAG64,
)
from .errors import BuildError, ParseError
from .models import IATEntry, decode_name, encode_dll_name, encode_function_name, ordinal_name, parse_ordinal_name
from .pe_parser import PEHeader, parse_pe_header
from .space import AddressSpace, RegionSpace
from .util import align_up, is_power_of_two, is_uint

__all__ = [
    "DEFAULT_ALIGNMENT",
    "ImportDescriptor",
    "ImportTable",
    "build_import_directory",
    "build_import_table",
    "describe_import_section",
    "group_entries",
    "parse_import_descriptors",
    "parse_import_directory",
    "parse_imports",
]

DEFAULT_ALIGNMENT = 0x200
_DESCRIPTOR = struct.Struct("<IIIII")
_HINT = struct.Struct("<H")


def _ordinal_flag(pointer_size: int) -> int:
    return ORDINAL_FLAG64 if pointer_size == 8 else ORDINAL_FLAG32


def _thunk_struct(pointer_size: int) -> struct.Struct:
    return struct.Struct("<Q" if pointer_size == 8 else "<I")


@dataclass(frozen=True)
class ImportDescriptor:
    """One ``IMAGE_IMPORT_DESCRIPTOR`` and the slots it covers.

    ``thunks`` are the lookup values (hint/name RVA or ordinal flag | ordinal),
    one per entry, in slot order.
    """

    module: str
    original_first_thunk: int
    name_rva: int
    first_thunk: int
    entries: tuple[IATEntry, ...]
    thunks: tuple[int, ...]


@dataclass(frozen=True)
class ImportTable:
    """A built (or parsed) import section placed at ``section_rva``."""

    data: bytes
    section_rva: int
    pointer_size: int
    descriptors: tuple[ImportDescriptor, ...]
    directory_rva: int
    directory_size: int
    iat_rva: int
    iat_size: int

    @property
    def entries(self) -> list[IATEntry]:
        return [entry for descriptor in self.descriptors for entry in descriptor.entries]

    @property
    def thunks(self) -> list[tuple[int, int]]:
        """``(IAT slot RVA, value)`` for every slot, in descriptor order."""
        return [
            (descriptor.first_thunk + index * self.pointer_size, value)
            for descriptor in self.descriptors
            for index, value in enumerate(descriptor.thunks)
        ]

    @property
    def end_rva(self) -> int:
        return self.section_rva + len(self.data)


def _check_pointer_size(pointer_size: object, error: type) -> int:
    if pointer_size not in (4, 8) or isinstance(pointer_size, bool):
        raise error("pointer_size must be 4 or 8")
    return int(pointer_size)  # type: ignore[call-overload]


def group_entries(entries: Sequence[IATEntry], pointer_size: int = 8) -> list[tuple[IATEntry, ...]]:
    """Sort ``entries`` by RVA and split them into descriptor groups: runs of
    adjacent slots that belong to the same module (compared case-insensitively)."""
    _check_pointer_size(pointer_size, BuildError)
    groups: list[list[IATEntry]] = []
    for entry in sorted(entries, key=lambda item: item.rva):
        if (
            groups
            and groups[-1][-1].rva + pointer_size == entry.rva
            and groups[-1][0].module.lower() == entry.module.lower()
        ):
            groups[-1].append(entry)
        else:
            groups.append([entry])
    return [tuple(group) for group in groups]


def _validate_entries(entries: Sequence[IATEntry], pointer_size: int) -> list[IATEntry]:
    if isinstance(entries, (str, bytes)) or not isinstance(entries, Sequence):
        raise BuildError("iat_entries must be a sequence of IATEntry")
    if not entries:
        raise BuildError("there are no IAT entries to import")
    if len(entries) > MAX_IMPORT_ENTRIES:
        raise BuildError(f"{len(entries)} IAT entries exceed the limit of {MAX_IMPORT_ENTRIES}")
    ordered = []
    for entry in entries:
        if not isinstance(entry, IATEntry):
            raise BuildError(f"expected IATEntry, not {type(entry).__name__}")
        rva = entry.rva
        if not isinstance(rva, int) or isinstance(rva, bool) or rva <= 0 or rva + pointer_size > 0xFFFFFFFF:
            raise BuildError(f"IAT slot RVA {rva!r} is out of range")
        if rva % pointer_size:
            raise BuildError(f"IAT slot RVA {rva:#x} is not aligned to {pointer_size} bytes")
        ordered.append(entry)
    ordered.sort(key=lambda item: item.rva)
    for previous, current in zip(ordered, ordered[1:]):
        if current.rva == previous.rva:
            raise BuildError(f"two IAT entries use the slot at RVA {current.rva:#x}")
    return ordered


def build_import_table(
    iat_entries: Sequence[IATEntry],
    section_rva: int,
    *,
    pointer_size: int = 8,
    alignment: int = DEFAULT_ALIGNMENT,
) -> ImportTable:
    """Build an import section for ``iat_entries`` to be placed at ``section_rva``.

    ``pointer_size`` is 8 for PE32+ and 4 for PE32.  The result is padded to a
    multiple of ``alignment`` (a power of two up to 0x10000).  Raises
    :class:`BuildError` for empty input, invalid names, misaligned, duplicate or
    out-of-range slots, slots inside the new section, or a section that would
    end beyond RVA 0x7FFFFFFF (hint/name RVAs must fit in 31 bits).
    """
    size = _check_pointer_size(pointer_size, BuildError)
    if not isinstance(section_rva, int) or isinstance(section_rva, bool) or not 0 < section_rva <= MAX_THUNK_RVA:
        raise BuildError(f"section RVA {section_rva!r} is out of range")
    if section_rva % size:
        raise BuildError(f"section RVA {section_rva:#x} is not aligned to {size} bytes")
    if not is_power_of_two(alignment) or alignment > 0x10000:
        raise BuildError("alignment must be a power of two no larger than 0x10000")
    ordered = _validate_entries(iat_entries, size)

    encoded_modules: dict[str, bytes] = {}
    encoded_names: dict[str, Optional[bytes]] = {}
    for entry in ordered:
        if entry.module not in encoded_modules:
            encoded_modules[entry.module] = encode_dll_name(entry.module)
        if entry.name not in encoded_names:
            encoded_names[entry.name] = None if parse_ordinal_name(entry.name) is not None else encode_function_name(
                entry.name
            )
    groups = group_entries(ordered, size)
    if len(groups) > MAX_IMPORT_DESCRIPTORS:
        raise BuildError(f"{len(groups)} import descriptors exceed the limit of {MAX_IMPORT_DESCRIPTORS}")

    # Layout: descriptors, lookup tables, hint/name entries, DLL names.
    offset = align_up((len(groups) + 1) * IMPORT_DESCRIPTOR_SIZE, size)
    lookup_offsets = []
    for group in groups:
        lookup_offsets.append(offset)
        offset += (len(group) + 1) * size
    hint_names: dict[tuple[str, bytes], tuple[int, int]] = {}
    for group in groups:
        module_key = group[0].module.lower()
        for entry in group:
            raw = encoded_names[entry.name]
            if raw is not None and (module_key, raw) not in hint_names:
                offset = align_up(offset, 2)
                hint = entry.hint if is_uint(entry.hint, 16) else 0
                hint_names[(module_key, raw)] = (offset, hint)
                offset += _HINT.size + len(raw) + 1
    dll_names: dict[str, tuple[int, bytes]] = {}
    for group in groups:
        module_key = group[0].module.lower()
        if module_key not in dll_names:
            raw = encoded_modules[group[0].module]
            dll_names[module_key] = (offset, raw)
            offset += len(raw) + 1
    total = align_up(offset, alignment)
    if section_rva + total - 1 > MAX_THUNK_RVA:
        raise BuildError(f"an import section at RVA {section_rva:#x} would end beyond RVA {MAX_THUNK_RVA:#x}")
    section_end = section_rva + total
    for entry in ordered:
        if entry.rva < section_end and entry.rva + size > section_rva:
            raise BuildError(f"IAT slot {entry.rva:#x} lies inside the new import section")

    buffer = bytearray(total)
    thunk = _thunk_struct(size)
    flag = _ordinal_flag(size)
    descriptors = []
    for index, group in enumerate(groups):
        module_key = group[0].module.lower()
        lookup_rva = section_rva + lookup_offsets[index]
        name_rva = section_rva + dll_names[module_key][0]
        values = []
        for position, entry in enumerate(group):
            raw = encoded_names[entry.name]
            if raw is None:
                ordinal = parse_ordinal_name(entry.name)
                assert ordinal is not None
                value = flag | ordinal
            else:
                value = section_rva + hint_names[(module_key, raw)][0]
            thunk.pack_into(buffer, lookup_offsets[index] + position * size, value)
            values.append(value)
        _DESCRIPTOR.pack_into(buffer, index * IMPORT_DESCRIPTOR_SIZE, lookup_rva, 0, 0, name_rva, group[0].rva)
        descriptors.append(
            ImportDescriptor(
                module=group[0].module,
                original_first_thunk=lookup_rva,
                name_rva=name_rva,
                first_thunk=group[0].rva,
                entries=group,
                thunks=tuple(values),
            )
        )
    for (_, raw), (position, hint) in hint_names.items():
        _HINT.pack_into(buffer, position, hint)
        buffer[position + _HINT.size : position + _HINT.size + len(raw)] = raw
    for position, raw in dll_names.values():
        buffer[position : position + len(raw)] = raw

    first = ordered[0].rva
    last = ordered[-1].rva + size
    return ImportTable(
        data=bytes(buffer),
        section_rva=section_rva,
        pointer_size=size,
        descriptors=tuple(descriptors),
        directory_rva=section_rva,
        directory_size=(len(groups) + 1) * IMPORT_DESCRIPTOR_SIZE,
        iat_rva=first,
        iat_size=last - first,
    )


def build_import_directory(
    iat_entries: Sequence[IATEntry],
    section_rva: int,
    *,
    pointer_size: int = 8,
    alignment: int = DEFAULT_ALIGNMENT,
) -> bytes:
    """The bytes of :func:`build_import_table`'s section."""
    return build_import_table(iat_entries, section_rva, pointer_size=pointer_size, alignment=alignment).data


def parse_import_descriptors(
    space: AddressSpace,
    directory_rva: int,
    pointer_size: int,
    *,
    max_descriptors: int = MAX_IMPORT_DESCRIPTORS,
    max_entries: int = MAX_IMPORT_ENTRIES,
) -> list[ImportDescriptor]:
    """Walk the descriptor array at ``directory_rva`` the way the loader does.

    The walk stops at the first descriptor whose ``Name`` or ``FirstThunk`` is 0.
    Lookup values come from ``OriginalFirstThunk`` or, when that is 0, from the
    IAT itself.  Raises :class:`ParseError` on unreadable or malformed data or
    when ``max_descriptors``/``max_entries`` are exceeded.
    """
    size = _check_pointer_size(pointer_size, ParseError)
    flag = _ordinal_flag(size)
    descriptors: list[ImportDescriptor] = []
    total = 0
    while True:
        index = len(descriptors)
        lookup_rva, _timestamp, _chain, name_rva, first_thunk = _DESCRIPTOR.unpack(
            space.read(directory_rva + index * IMPORT_DESCRIPTOR_SIZE, IMPORT_DESCRIPTOR_SIZE)
        )
        if name_rva == 0 or first_thunk == 0:
            return descriptors
        if index >= max_descriptors:
            raise ParseError(f"more than {max_descriptors} import descriptors")
        module = decode_name(space.cstring(name_rva, MAX_DLL_NAME_LENGTH))
        if not module:
            raise ParseError(f"import descriptor {index} has an empty DLL name")
        table = lookup_rva or first_thunk
        entries: list[IATEntry] = []
        values: list[int] = []
        while True:
            value = space.ptr(table + len(values) * size, size)
            if value == 0:
                break
            total += 1
            if total > max_entries:
                raise ParseError(f"more than {max_entries} imported functions")
            hint = 0
            if value & flag:
                name = ordinal_name(value & 0xFFFF)
            else:
                if value > MAX_THUNK_RVA:
                    raise ParseError(f"hint/name RVA {value:#x} is out of range")
                hint = space.u16(value)
                raw = space.cstring(value + _HINT.size, MAX_NAME_LENGTH)
                if not raw:
                    raise ParseError(f"empty import name at RVA {value:#x}")
                name = decode_name(raw)
            entries.append(IATEntry(first_thunk + len(values) * size, module, name, hint=hint))
            values.append(value)
        descriptors.append(
            ImportDescriptor(
                module=module,
                original_first_thunk=lookup_rva,
                name_rva=name_rva,
                first_thunk=first_thunk,
                entries=tuple(entries),
                thunks=tuple(values),
            )
        )


def parse_import_directory(
    space: AddressSpace,
    directory_rva: int,
    pointer_size: int,
    *,
    max_descriptors: int = MAX_IMPORT_DESCRIPTORS,
    max_entries: int = MAX_IMPORT_ENTRIES,
) -> list[IATEntry]:
    """Every imported function of the directory at ``directory_rva``, in
    descriptor order (see :func:`parse_import_descriptors`)."""
    descriptors = parse_import_descriptors(
        space, directory_rva, pointer_size, max_descriptors=max_descriptors, max_entries=max_entries
    )
    return [entry for descriptor in descriptors for entry in descriptor.entries]


def parse_imports(data: Buffer, header: Optional[PEHeader] = None, *, mapped: bool = False) -> list[IATEntry]:
    """Imports of a PE file (``mapped=False``) or memory image.  A missing import
    directory (RVA 0) yields an empty list."""
    if header is None:
        header = parse_pe_header(data)
    directory = header.directory(DIR_IMPORT)
    if directory.rva == 0:
        return []
    space = RegionSpace.for_mapped(data) if mapped else RegionSpace.for_file(data, header)
    return parse_import_directory(space, directory.rva, header.pointer_size)


def describe_import_section(data: Buffer, section_rva: int, pointer_size: int) -> ImportTable:
    """Recover an :class:`ImportTable` from section bytes built for ``section_rva``.

    The descriptor array must start the section and every descriptor needs an
    ``OriginalFirstThunk`` table inside it (as :func:`build_import_table` emits).
    """
    blob = bytes(data)
    space = RegionSpace([(section_rva, len(blob), blob)])
    descriptors = parse_import_descriptors(space, section_rva, pointer_size)
    if not descriptors:
        raise ParseError("the import section holds no import descriptors")
    for descriptor in descriptors:
        if not descriptor.original_first_thunk:
            raise ParseError(f"the descriptor for {descriptor.module} has no OriginalFirstThunk table")
    slots = [entry.rva for descriptor in descriptors for entry in descriptor.entries]
    size = int(pointer_size)
    first = min(slots) if slots else 0
    last = max(slots) + size if slots else 0
    return ImportTable(
        data=blob,
        section_rva=section_rva,
        pointer_size=size,
        descriptors=tuple(descriptors),
        directory_rva=section_rva,
        directory_size=(len(descriptors) + 1) * IMPORT_DESCRIPTOR_SIZE,
        iat_rva=first,
        iat_size=last - first,
    )
