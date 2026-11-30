"""Helpers that build memory images with hand-placed bytes for the core tests.

Built with :mod:`_pe_factory` only; nothing here uses ``pe_rebuilder``.
"""

from __future__ import annotations

import struct
from typing import Optional

from _pe_factory import SCN_CODE, SCN_DATA, SCN_RDATA, SectionSpec, build_pe, load_like_windows

DIRECTORY_OFFSET_64 = 112
DIRECTORY_OFFSET_32 = 96


class Image:
    """A mutable memory image of a small PE built by :func:`_pe_factory.build_pe`."""

    def __init__(
        self,
        *,
        pe32_plus: bool = True,
        base: Optional[int] = None,
        text: int = 0x400,
        rdata: int = 0x400,
        data: int = 0x400,
        extra: Optional[list[SectionSpec]] = None,
        with_reloc: bool = False,
        dll: bool = False,
        entry_rva: Optional[int] = None,
    ) -> None:
        sections = [
            SectionSpec(".text", b"\xCC" * text, 0, SCN_CODE),
            SectionSpec(".rdata", bytes(rdata), 0, SCN_RDATA),
            SectionSpec(".data", bytes(data), 0, SCN_DATA),
        ] + list(extra or [])
        self.built = build_pe(pe32_plus=pe32_plus, sections=sections, with_reloc=with_reloc, dll=dll, entry_rva=entry_rva)
        self.base = base if base is not None else (0x140000000 if pe32_plus else 0x400000)
        self.pe32_plus = pe32_plus
        self.data = bytearray(load_like_windows(self.built, image_base=self.base))
        self.rva = dict(self.built.section_rvas)

    @property
    def pointer_size(self) -> int:
        return 8 if self.pe32_plus else 4

    @property
    def optional(self) -> int:
        return struct.unpack_from("<I", self.data, 0x3C)[0] + 24

    def write(self, rva: int, raw: bytes) -> None:
        self.data[rva : rva + len(raw)] = raw

    def pointer(self, rva: int, value: int) -> None:
        struct.pack_into("<Q" if self.pe32_plus else "<I", self.data, rva, value)

    def read_pointer(self, rva: int) -> int:
        return struct.unpack_from("<Q" if self.pe32_plus else "<I", self.data, rva)[0]

    def directory(self, index: int, rva: int, size: int) -> None:
        offset = self.optional + (DIRECTORY_OFFSET_64 if self.pe32_plus else DIRECTORY_OFFSET_32) + 8 * index
        struct.pack_into("<II", self.data, offset, rva, size)

    def set_entry(self, rva: int) -> None:
        struct.pack_into("<I", self.data, self.optional + 16, rva)

    def set_dll_characteristics(self, value: int) -> None:
        struct.pack_into("<H", self.data, self.optional + 70, value)

    def section_flags(self, index: int, flags: int) -> None:
        optional_size = struct.unpack_from("<H", self.data, self.optional - 4)[0]
        table = self.optional + optional_size
        struct.pack_into("<I", self.data, table + 40 * index + 36, flags)

    def bytes(self) -> bytes:
        return bytes(self.data)


def hint_name(image: Image, rva: int, name: str, hint: int = 0) -> int:
    """Write an IMAGE_IMPORT_BY_NAME at ``rva``; returns the RVA after it."""
    raw = struct.pack("<H", hint) + name.encode() + b"\x00"
    image.write(rva, raw)
    return rva + len(raw) + (len(raw) & 1)


def add_delay_import(
    image: Image,
    *,
    descriptor: int,
    dll: str,
    functions: list[str],
    iat: int,
    names_table: int,
    strings: int,
    module_handle: int = 0,
    unload_iat: int = 0,
    rva_based: bool = True,
) -> list[int]:
    """Write one delay-load descriptor (and a terminator); returns the IAT slot RVAs."""
    size = image.pointer_size
    translate = 0 if rva_based else image.base
    position = strings
    image.write(position, dll.encode() + b"\x00")
    name_rva = position
    position += len(dll) + 2
    for index, function in enumerate(functions):
        if function.startswith("#"):
            value = (1 << (63 if size == 8 else 31)) | int(function[1:])
        else:
            value = position + translate
            position = hint_name(image, position, function, hint=index)
        image.pointer(names_table + index * size, value)
    image.pointer(names_table + len(functions) * size, 0)

    def field(rva: int) -> int:
        return rva + translate if rva else 0

    image.write(
        descriptor,
        struct.pack(
            "<8I", 1 if rva_based else 0, field(name_rva), field(module_handle), field(iat), field(names_table), 0,
            field(unload_iat), 0,
        )
        + bytes(32),
    )
    image.directory(13, descriptor, 64)
    return [iat + index * size for index in range(len(functions))]


def rip_disp(instruction_end: int, target: int) -> bytes:
    """32-bit displacement from ``instruction_end`` to ``target``."""
    return struct.pack("<i", target - instruction_end)
