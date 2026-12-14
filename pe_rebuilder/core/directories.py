"""Import and delay-load directories as they are found in a memory image.

The loader leaves a module's import directory in place after binding.  Unless a
packer destroyed it, its lookup tables (``OriginalFirstThunk``) still name the
function behind every IAT slot - including slots a hook or a shim redirected,
imports by ordinal and API set DLL names - so it is better evidence than the
slot values.  :func:`read_import_directory` parses it tolerantly: a damaged
descriptor is skipped and reported, the others are still used.

:func:`read_delay_directory` parses the delay-load descriptors
(``ImgDelayDescr``), whose IAT slots start out pointing at small thunks inside
the image and are bound on first use.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from .byte_reader import Buffer
from .constants import (
    DIR_DELAY_IMPORT,
    DIR_IMPORT,
    IMPORT_DESCRIPTOR_SIZE,
    MAX_DLL_NAME_LENGTH,
    MAX_IMPORT_DESCRIPTORS,
    MAX_IMPORT_ENTRIES,
    MAX_NAME_LENGTH,
    ORDINAL_FLAG32,
    ORDINAL_FLAG64,
)
from .errors import BuildError, ParseError
from .models import SOURCE_DELAY, SOURCE_DIRECTORY, IATEntry, decode_name, encode_dll_name, encode_function_name, ordinal_name
from .pe_parser import PEHeader
from .space import RegionSpace

__all__ = [
    "DELAY_DESCRIPTOR_SIZE",
    "DelayDescriptor",
    "DirectoryDescriptor",
    "DirectoryImports",
    "read_delay_directory",
    "read_import_directory",
    "slot_value",
]

DELAY_DESCRIPTOR_SIZE = 32
_DESCRIPTOR = struct.Struct("<IIIII")
_DELAY = struct.Struct("<8I")
_DELAY_RVA_BASED = 1


@dataclass(frozen=True)
class DirectoryDescriptor:
    """One usable import descriptor of a memory image.  ``rva`` is the RVA of
    the descriptor itself; ``thunks`` are the lookup values of its slots."""

    rva: int
    module: str
    original_first_thunk: int
    timestamp: int
    forwarder_chain: int
    first_thunk: int
    entries: tuple[IATEntry, ...]
    thunks: tuple[int, ...]


@dataclass(frozen=True)
class DirectoryImports:
    """Result of :func:`read_import_directory`.

    * ``descriptors``: descriptors with a readable lookup table and DLL name.
    * ``without_lookup``: ``(descriptor RVA, DLL name, FirstThunk)`` of
      descriptors whose ``OriginalFirstThunk`` is 0 (only the IAT itself, which
      in memory holds resolved addresses, could name their functions).
    * ``problems``: why descriptors were skipped.
    """

    present: bool = False
    descriptors: tuple[DirectoryDescriptor, ...] = ()
    without_lookup: tuple[tuple[int, str, int], ...] = ()
    problems: tuple[str, ...] = ()

    @property
    def entries(self) -> list[IATEntry]:
        return [entry for descriptor in self.descriptors for entry in descriptor.entries]


def _flag(pointer_size: int) -> int:
    return ORDINAL_FLAG64 if pointer_size == 8 else ORDINAL_FLAG32


def _function(space: RegionSpace, value: int, flag: int, translate: int = 0) -> tuple[str, int]:
    """``(name, hint)`` of a lookup value; ``translate`` is subtracted from
    hint/name addresses (the image base for VA-based delay descriptors)."""
    if value & flag:
        return ordinal_name(value & 0xFFFF), 0
    rva = value - translate
    if not 0 < rva <= 0x7FFFFFFF:
        raise ParseError(f"hint/name address {value:#x} is outside the image")
    hint = space.u16(rva)
    raw = space.cstring(rva + 2, MAX_NAME_LENGTH)
    if not raw:
        raise ParseError(f"empty import name at RVA {rva:#x}")
    name = decode_name(raw)
    try:
        encode_function_name(name)
    except BuildError as exc:
        raise ParseError(str(exc)) from None
    return name, hint


def _dll_name(space: RegionSpace, rva: int) -> str:
    module = decode_name(space.cstring(rva, MAX_DLL_NAME_LENGTH))
    try:
        encode_dll_name(module)
    except BuildError as exc:
        raise ParseError(str(exc)) from None
    return module


def _slot_ok(header: PEHeader, image_length: int, rva: int, pointer_size: int) -> bool:
    return rva > 0 and rva % pointer_size == 0 and rva + pointer_size <= image_length and header.section_for_rva(rva) is not None


def read_import_directory(
    image: Buffer,
    header: PEHeader,
    *,
    max_descriptors: int = MAX_IMPORT_DESCRIPTORS,
    max_entries: int = MAX_IMPORT_ENTRIES,
) -> DirectoryImports:
    """Parse the import directory of the memory image ``image``.

    A descriptor is used when its DLL name is valid, its ``FirstThunk`` is an
    aligned slot inside a section and every entry of its lookup table names a
    function.  Entries carry the hint from the hint/name table, the slot's
    current value as ``address`` and ``source="directory"``.  Never raises
    for malformed data: problems are reported in the result.
    """
    blob = bytes(image)
    directory = header.directory(DIR_IMPORT)
    if not directory.rva:
        return DirectoryImports()
    size = header.pointer_size
    flag = _flag(size)
    space = RegionSpace.for_mapped(blob)
    descriptors: list[DirectoryDescriptor] = []
    without: list[tuple[int, str, int]] = []
    problems: list[str] = []
    total = 0
    for index in range(max_descriptors + 1):
        rva = directory.rva + index * IMPORT_DESCRIPTOR_SIZE
        try:
            lookup, timestamp, chain, name_rva, first_thunk = _DESCRIPTOR.unpack(space.read(rva, IMPORT_DESCRIPTOR_SIZE))
        except ParseError as exc:
            problems.append(f"import descriptor {index} at RVA {rva:#x} cannot be read: {exc}")
            break
        if name_rva == 0 or first_thunk == 0:
            break
        if index == max_descriptors:
            problems.append(f"the import directory has more than {max_descriptors} descriptors; the rest was ignored")
            break
        try:
            module = _dll_name(space, name_rva)
        except ParseError as exc:
            problems.append(f"import descriptor {index}: the DLL name cannot be read ({exc})")
            continue
        if not _slot_ok(header, len(blob), first_thunk, size):
            problems.append(f"import descriptor {index} ({module}): FirstThunk {first_thunk:#x} is not a slot in a section")
            continue
        if lookup == 0:
            without.append((rva, module, first_thunk))
            continue
        entries: list[IATEntry] = []
        values: list[int] = []
        try:
            while True:
                if total >= max_entries:
                    raise ParseError(f"more than {max_entries} imported functions")
                value = space.ptr(lookup + len(values) * size, size)
                if value == 0:
                    break
                name, hint = _function(space, value, flag)
                slot = first_thunk + len(values) * size
                if not _slot_ok(header, len(blob), slot, size):
                    raise ParseError(f"slot {slot:#x} is outside the sections")
                current = int.from_bytes(blob[slot : slot + size], "little")
                entries.append(IATEntry(slot, module, name, address=current, hint=hint, source=SOURCE_DIRECTORY))
                values.append(value)
                total += 1
        except ParseError as exc:
            problems.append(f"import descriptor {index} ({module}): {exc}")
            continue
        if entries:
            descriptors.append(
                DirectoryDescriptor(rva, module, lookup, timestamp, chain, first_thunk, tuple(entries), tuple(values))
            )
    return DirectoryImports(True, tuple(descriptors), tuple(without), tuple(problems))


@dataclass(frozen=True)
class DelayDescriptor:
    """One delay-load descriptor (all fields converted to RVAs).

    ``names`` and ``hints`` describe the slots ``iat_rva``, ``iat_rva +
    pointer size``, ...; ``module_handle_rva`` is the variable the helper
    stores the DLL's module handle in and ``unload_iat_rva`` an optional copy
    of the unbound IAT (0 when absent)."""

    rva: int
    module: str
    rva_based: bool
    module_handle_rva: int
    iat_rva: int
    names: tuple[str, ...]
    hints: tuple[int, ...]
    unload_iat_rva: int
    pointer_size: int

    @property
    def slots(self) -> list[int]:
        return [self.iat_rva + index * self.pointer_size for index in range(len(self.names))]

    @property
    def end_rva(self) -> int:
        return self.iat_rva + len(self.names) * self.pointer_size

    def entries(self) -> list[IATEntry]:
        return [
            IATEntry(rva, self.module, name, hint=hint, source=SOURCE_DELAY)
            for rva, name, hint in zip(self.slots, self.names, self.hints)
        ]


def read_delay_directory(
    image: Buffer,
    header: PEHeader,
    image_base: int,
    *,
    max_descriptors: int = MAX_IMPORT_DESCRIPTORS,
    max_entries: int = MAX_IMPORT_ENTRIES,
) -> tuple[tuple[DelayDescriptor, ...], tuple[str, ...]]:
    """Delay-load descriptors of a memory image loaded at ``image_base``, and
    the problems that made others unusable.  Old (Visual C++ 6) descriptors
    (PE32 only) hold virtual addresses instead of RVAs; they are converted.  Never raises
    for malformed data."""
    blob = bytes(image)
    directory = header.directory(DIR_DELAY_IMPORT)
    if not directory.rva:
        return (), ()
    size = header.pointer_size
    flag = _flag(size)
    space = RegionSpace.for_mapped(blob)
    descriptors: list[DelayDescriptor] = []
    problems: list[str] = []
    total = 0
    for index in range(max_descriptors + 1):
        rva = directory.rva + index * DELAY_DESCRIPTOR_SIZE
        try:
            fields = _DELAY.unpack(space.read(rva, DELAY_DESCRIPTOR_SIZE))
        except ParseError as exc:
            problems.append(f"delay-load descriptor {index} at RVA {rva:#x} cannot be read: {exc}")
            break
        attributes, name, hmod, iat, names_table, _bound, unload, _stamp = fields
        if name == 0 or iat == 0:
            break
        if index == max_descriptors:
            problems.append(f"the delay-load directory has more than {max_descriptors} descriptors")
            break
        # Fields are virtual addresses in old (Visual C++ 6) PE32 descriptors; they
        # cannot be in PE32+, whose 32-bit fields only hold RVAs.
        rva_based = bool(attributes & _DELAY_RVA_BASED) or size == 8
        translate = 0 if rva_based else image_base

        def convert(value: int) -> int:
            return value - translate if value else 0

        try:
            module = _dll_name(space, convert(name))
            iat_rva = convert(iat)
            int_rva = convert(names_table)
            if not _slot_ok(header, len(blob), iat_rva, size) or int_rva <= 0:
                raise ParseError(f"its IAT ({iat:#x}) or name table ({names_table:#x}) is not inside the image")
            names: list[str] = []
            hints: list[int] = []
            while True:
                if total >= max_entries:
                    raise ParseError(f"more than {max_entries} delay-loaded functions")
                value = space.ptr(int_rva + len(names) * size, size)
                if value == 0:
                    break
                if not _slot_ok(header, len(blob), iat_rva + len(names) * size, size):
                    raise ParseError(f"slot {iat_rva + len(names) * size:#x} is outside the sections")
                function, hint = _function(space, value, flag, 0 if value & flag else translate)
                names.append(function)
                hints.append(hint)
                total += 1
        except ParseError as exc:
            problems.append(f"delay-load descriptor {index}: {exc}")
            continue
        handle_rva = convert(hmod)
        unload_rva = convert(unload)
        descriptors.append(
            DelayDescriptor(
                rva=rva,
                module=module,
                rva_based=rva_based,
                module_handle_rva=handle_rva if 0 < handle_rva and handle_rva + size <= len(blob) else 0,
                iat_rva=iat_rva,
                names=tuple(names),
                hints=tuple(hints),
                unload_iat_rva=unload_rva if 0 < unload_rva and unload_rva + size * len(names) <= len(blob) else 0,
                pointer_size=size,
            )
        )
    return tuple(descriptors), tuple(problems)


def slot_value(image: Buffer, rva: int, pointer_size: int) -> Optional[int]:
    """The pointer at ``rva`` of ``image``, or None when it does not fit."""
    if rva < 0 or rva + pointer_size > len(image):
        return None
    return int.from_bytes(image[rva : rva + pointer_size], "little")
