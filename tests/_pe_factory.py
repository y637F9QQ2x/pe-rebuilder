"""Independent builder of small PE files for the tests.

Nothing here uses ``pe_rebuilder``: the files are laid out by hand from the
Microsoft PE format specification so the tests can check the plugin against an
implementation that does not share its code.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional, Sequence

SCN_CODE = 0x60000020  # code | execute | read
SCN_RDATA = 0x40000040  # initialized data | read
SCN_DATA = 0xC0000040  # initialized data | read | write
SCN_BSS = 0xC0000080  # uninitialized data | read | write

MACHINE_AMD64 = 0x8664
MACHINE_I386 = 0x14C


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass
class SectionSpec:
    name: str
    data: bytes = b""
    vsize: int = 0
    characteristics: int = SCN_RDATA


@dataclass
class BuiltPE:
    data: bytes
    image_base: int
    pe32_plus: bool
    file_alignment: int
    section_alignment: int
    header_size: int
    size_of_image: int
    entry_rva: int
    sections: list[tuple[str, int, int, int, int, int]]  # name, rva, vsize, raw offset, raw size, flags
    section_rvas: dict[str, int] = field(default_factory=dict)
    iat: dict[tuple[str, str], int] = field(default_factory=dict)  # (dll, function) -> IAT slot RVA
    iat_range: tuple[int, int] = (0, 0)
    import_directory: tuple[int, int] = (0, 0)
    exports: dict[str, int] = field(default_factory=dict)  # name -> RVA
    checksum_offset: int = 0

    @property
    def pointer_size(self) -> int:
        return 8 if self.pe32_plus else 4


def _import_section(imports: dict[str, Sequence[str]], pointer_size: int) -> tuple[int, callable]:
    """Size and filler of an MSVC-like .idata section (descriptors, ILTs, IATs, names)."""
    dlls = list(imports)
    descriptors = (len(dlls) + 1) * 20
    offset = align(descriptors, pointer_size)
    ilt = {}
    for dll in dlls:
        ilt[dll] = offset
        offset += (len(imports[dll]) + 1) * pointer_size
    iat = {}
    for dll in dlls:
        iat[dll] = offset
        offset += (len(imports[dll]) + 1) * pointer_size
    hints = {}
    for dll in dlls:
        for name in imports[dll]:
            if not name.startswith("#"):
                offset = align(offset, 2)
                hints[(dll, name)] = offset
                offset += 2 + len(name) + 1
    names = {}
    for dll in dlls:
        names[dll] = offset
        offset += len(dll) + 1
    size = offset

    def fill(rva: int) -> tuple[bytes, dict[tuple[str, str], int], tuple[int, int]]:
        buf = bytearray(size)
        thunk = "<Q" if pointer_size == 8 else "<I"
        flag = 1 << (63 if pointer_size == 8 else 31)
        slots = {}
        for index, dll in enumerate(dlls):
            struct.pack_into("<IIIII", buf, index * 20, rva + ilt[dll], 0, 0, rva + names[dll], rva + iat[dll])
            for position, name in enumerate(imports[dll]):
                value = flag | int(name[1:]) if name.startswith("#") else rva + hints[(dll, name)]
                struct.pack_into(thunk, buf, ilt[dll] + position * pointer_size, value)
                struct.pack_into(thunk, buf, iat[dll] + position * pointer_size, value)
                slots[(dll, name)] = rva + iat[dll] + position * pointer_size
            buf[names[dll] : names[dll] + len(dll)] = dll.encode()
        for (dll, name), position in hints.items():
            buf[position + 2 : position + 2 + len(name)] = name.encode()
        first_iat = min(iat.values())
        last_iat = max(iat[dll] + (len(imports[dll]) + 1) * pointer_size for dll in dlls)
        return bytes(buf), slots, (rva + first_iat, last_iat - first_iat)

    return size, fill


def _export_section(exports: Sequence[tuple[str, int]], dll_name: str, forwarders: dict[str, str]):
    """Size and filler of an export directory.  ``exports`` are (name, RVA) pairs;
    names in ``forwarders`` are forwarded to the given string instead."""
    count = len(exports)
    offset = 40
    functions = offset
    offset += 4 * count
    names = offset
    offset += 4 * count
    ordinals = offset
    offset += 2 * count
    name_offsets = {}
    dll_offset = offset
    offset += len(dll_name) + 1
    for name, _ in exports:
        name_offsets[name] = offset
        offset += len(name) + 1
    forward_offsets = {}
    for name, target in forwarders.items():
        forward_offsets[name] = offset
        offset += len(target) + 1
    size = offset
    sorted_names = sorted(name for name, _ in exports)
    index_of = {name: index for index, (name, _) in enumerate(exports)}

    def fill(rva: int) -> tuple[bytes, dict[str, int]]:
        buf = bytearray(size)
        struct.pack_into(
            "<IIHHIIIIIII", buf, 0, 0, 0, 0, 0, rva + dll_offset, 1, count, count,
            rva + functions, rva + names, rva + ordinals,
        )
        buf[dll_offset : dll_offset + len(dll_name)] = dll_name.encode()
        result = {}
        for index, (name, target_rva) in enumerate(exports):
            if name in forwarders:
                value = rva + forward_offsets[name]
                buf[forward_offsets[name] : forward_offsets[name] + len(forwarders[name])] = forwarders[name].encode()
            else:
                value = target_rva
                result[name] = target_rva
            struct.pack_into("<I", buf, functions + 4 * index, value)
            buf[name_offsets[name] : name_offsets[name] + len(name)] = name.encode()
        for position, name in enumerate(sorted_names):
            struct.pack_into("<I", buf, names + 4 * position, rva + name_offsets[name])
            struct.pack_into("<H", buf, ordinals + 2 * position, index_of[name])
        return bytes(buf), result

    return size, fill


def build_pe(
    *,
    pe32_plus: bool = True,
    image_base: Optional[int] = None,
    sections: Sequence[SectionSpec] = (),
    imports: Optional[dict[str, Sequence[str]]] = None,
    exports: Optional[Sequence[tuple[str, int]]] = None,
    forwarders: Optional[dict[str, str]] = None,
    export_name: str = "test.dll",
    dll: bool = False,
    entry_rva: Optional[int] = None,
    file_alignment: int = 0x200,
    section_alignment: int = 0x1000,
    e_lfanew: int = 0x80,
    dll_characteristics: Optional[int] = None,
    subsystem: int = 3,
    with_reloc: bool = True,
    directory_count: int = 16,
    timestamp: int = 0x5F000000,
) -> BuiltPE:
    pointer_size = 8 if pe32_plus else 4
    if image_base is None:
        image_base = (0x180000000 if dll else 0x140000000) if pe32_plus else (0x10000000 if dll else 0x400000)
    optional_size = (112 if pe32_plus else 96) + 8 * directory_count
    specs = [SectionSpec(s.name, s.data, s.vsize, s.characteristics) for s in sections]
    import_fill = export_fill = None
    if imports:
        size, import_fill = _import_section(imports, pointer_size)
        specs.append(SectionSpec(".idata", bytes(size), 0, SCN_RDATA))
    if exports:
        size, export_fill = _export_section(exports, export_name, forwarders or {})
        specs.append(SectionSpec(".edata", bytes(size), 0, SCN_RDATA))
    if with_reloc:
        specs.append(SectionSpec(".reloc", bytes(12), 0, 0x42000040))
    count = len(specs)
    header_size = align(e_lfanew + 24 + optional_size + 40 * count, file_alignment)

    # Assign addresses.
    rva = align(header_size, section_alignment)
    raw = header_size
    placed = []
    for spec in specs:
        vsize = spec.vsize or max(len(spec.data), 1)
        raw_size = align(len(spec.data), file_alignment)
        placed.append([spec, rva, vsize, raw if raw_size else 0, raw_size])
        raw += raw_size
        rva = align(rva + vsize, section_alignment)
    size_of_image = rva
    by_name = {entry[0].name: entry for entry in placed}

    built = BuiltPE(
        data=b"",
        image_base=image_base,
        pe32_plus=pe32_plus,
        file_alignment=file_alignment,
        section_alignment=section_alignment,
        header_size=header_size,
        size_of_image=size_of_image,
        entry_rva=0,
        sections=[],
    )
    directories = [(0, 0)] * 16
    if import_fill is not None:
        entry = by_name[".idata"]
        content, slots, iat_range = import_fill(entry[1])
        entry[0] = SectionSpec(".idata", content, 0, SCN_RDATA)
        built.iat = slots
        built.iat_range = iat_range
        directories[1] = (entry[1], (len(imports) + 1) * 20)
        directories[12] = iat_range
        built.import_directory = directories[1]
    if export_fill is not None:
        entry = by_name[".edata"]
        content, result = export_fill(entry[1])
        entry[0] = SectionSpec(".edata", content, 0, SCN_RDATA)
        built.exports = result
        directories[0] = (entry[1], len(content))
    if with_reloc:
        entry = by_name[".reloc"]
        page = placed[0][1]
        entry[0] = SectionSpec(".reloc", struct.pack("<IIHH", page, 12, 0, 0), 0, 0x42000040)
        directories[5] = (entry[1], 12)

    code = next((entry for entry in placed if entry[0].characteristics & 0x20), None)
    if entry_rva is None:
        entry_rva = 0 if dll or code is None else code[1]
    built.entry_rva = entry_rva

    data = bytearray(raw)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    stub = b"This program cannot be run in DOS mode.\r\r\n$"
    if e_lfanew >= 0x40 + len(stub):
        data[0x40 : 0x40 + len(stub)] = stub
    data[e_lfanew : e_lfanew + 4] = b"PE\0\0"
    machine = MACHINE_AMD64 if pe32_plus else MACHINE_I386
    characteristics = 0x0002 | (0x0020 if pe32_plus else 0x0100) | (0x2000 if dll else 0)
    struct.pack_into("<HHIIIHH", data, e_lfanew + 4, machine, count, timestamp, 0, 0, optional_size, characteristics)
    opt = e_lfanew + 24
    if dll_characteristics is None:
        dll_characteristics = 0x0160 if pe32_plus else 0x0140
    size_code = sum(entry[4] for entry in placed if entry[0].characteristics & 0x20)
    size_init = sum(entry[4] for entry in placed if entry[0].characteristics & 0x40)
    base_of_code = code[1] if code else 0
    struct.pack_into("<HBBIIIII", data, opt, 0x20B if pe32_plus else 0x10B, 14, 0, size_code, size_init, 0, entry_rva, base_of_code)
    if pe32_plus:
        struct.pack_into("<Q", data, opt + 24, image_base)
    else:
        struct.pack_into("<II", data, opt + 24, 0, image_base)
    struct.pack_into("<II", data, opt + 32, section_alignment, file_alignment)
    struct.pack_into("<HHHHHHI", data, opt + 40, 6, 0, 0, 0, 6, 0, 0)
    struct.pack_into("<IIIHH", data, opt + 56, size_of_image, header_size, 0, subsystem, dll_characteristics)
    if pe32_plus:
        struct.pack_into("<QQQQII", data, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, directory_count)
        directories_offset = opt + 112
    else:
        struct.pack_into("<IIIIII", data, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, directory_count)
        directories_offset = opt + 96
    for index in range(directory_count):
        struct.pack_into("<II", data, directories_offset + 8 * index, *directories[index])
    table = opt + optional_size
    for index, (spec, section_rva, vsize, raw_offset, raw_size) in enumerate(placed):
        struct.pack_into(
            "<8sIIIIIIHHI", data, table + 40 * index, spec.name.encode("latin-1"), vsize, section_rva,
            raw_size, raw_offset, 0, 0, 0, 0, spec.characteristics,
        )
        data[raw_offset : raw_offset + len(spec.data)] = spec.data
        built.sections.append((spec.name, section_rva, vsize, raw_offset, raw_size, spec.characteristics))
        built.section_rvas[spec.name] = section_rva
    built.checksum_offset = opt + 64
    built.data = bytes(data)
    return built


SHARED_RAW_OFFSET = 0x200
SHARED_FIRST_RVA = 0x1000
SHARED_EXPORT_TARGET = 0x2000


def shared_raw_data_pe(file_size: int, *, distinct_vas: bool, sections: int = 1024) -> bytes:
    """A hostile PE32+ DLL of ``file_size`` bytes whose ``sections`` section
    headers all map the file data from offset 0x200 with SizeOfRawData
    0xFFFFFFFF: every section at RVA 0x1000 (``distinct_vas=False``), or at
    consecutive RVAs that do not overlap, each as large as the file.

    Section 0 maps file offset 0x200 at RVA 0x1000.  An export directory right
    after the headers names one function, ``Probe`` (RVA 0x2000), of
    ``probe.dll``; the file ends with the bytes ``TAIL``."""
    e_lfanew, optional_size = 0x40, 112 + 8 * 16
    table = e_lfanew + 24 + optional_size
    header_size = align(table + 40 * sections, 0x200)
    if file_size < header_size + 0x200:
        raise ValueError("file_size leaves no room for the export directory")
    stride = align(file_size, 0x1000)
    data = bytearray(file_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew : e_lfanew + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, e_lfanew + 4, MACHINE_AMD64, sections, 0, 0, 0, optional_size, 0x2022)
    opt = e_lfanew + 24
    struct.pack_into("<HBBIIIII", data, opt, 0x20B, 14, 0, 0, 0, 0, 0, 0)
    struct.pack_into("<Q", data, opt + 24, 0x180000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    size_of_image = SHARED_FIRST_RVA + (sections * stride if distinct_vas else 0x20000000)
    struct.pack_into("<IIIHH", data, opt + 56, size_of_image, header_size, 0, 2, 0)
    struct.pack_into("<I", data, opt + 108, 16)
    export = header_size
    export_rva = export - SHARED_RAW_OFFSET + SHARED_FIRST_RVA
    struct.pack_into("<II", data, opt + 112, export_rva, 0x100)
    for index in range(sections):
        vaddr, vsize = (SHARED_FIRST_RVA + index * stride, stride) if distinct_vas else (SHARED_FIRST_RVA, 0)
        struct.pack_into(
            "<8sIIIIIIHHI", data, table + 40 * index, b".shared", vsize, vaddr, 0xFFFFFFFF, SHARED_RAW_OFFSET,
            0, 0, 0, 0, SCN_DATA,
        )
    struct.pack_into(
        "<IIHHIIIIIII", data, export, 0, 0, 0, 0, export_rva + 0x70, 1, 1, 1,
        export_rva + 0x40, export_rva + 0x50, export_rva + 0x60,
    )
    struct.pack_into("<I", data, export + 0x40, SHARED_EXPORT_TARGET)
    struct.pack_into("<I", data, export + 0x50, export_rva + 0x80)
    struct.pack_into("<H", data, export + 0x60, 0)
    data[export + 0x70 : export + 0x7A] = b"probe.dll\0"
    data[export + 0x80 : export + 0x86] = b"Probe\0"
    data[-4:] = b"TAIL"
    return bytes(data)


def load_like_windows(built: BuiltPE, image_base: Optional[int] = None) -> bytes:
    """A memory image of ``built`` as the loader would map it (no relocation),
    without using pe_rebuilder."""
    image = bytearray(built.size_of_image)
    image[: built.header_size] = built.data[: built.header_size]
    for _name, rva, vsize, raw_offset, raw_size, _flags in built.sections:
        count = min(raw_size, align(vsize, built.section_alignment))
        image[rva : rva + count] = built.data[raw_offset : raw_offset + count]
    if image_base is not None:
        opt = struct.unpack_from("<I", image, 0x3C)[0] + 24
        if built.pe32_plus:
            struct.pack_into("<Q", image, opt + 24, image_base)
        else:
            struct.pack_into("<I", image, opt + 28, image_base)
    return bytes(image)


def resolve_iat(image: bytes, built: BuiltPE, addresses: dict[tuple[str, str], int]) -> bytes:
    """Write resolved addresses into the IAT slots of a memory image, as the loader does."""
    out = bytearray(image)
    fmt = "<Q" if built.pe32_plus else "<I"
    for key, rva in built.iat.items():
        struct.pack_into(fmt, out, rva, addresses[key])
    return bytes(out)
