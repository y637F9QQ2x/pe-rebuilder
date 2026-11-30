"""A synthetic process: a "packed" main module whose imports were resolved by
hand, and the DLLs it imports from, all mapped into one memory space.

Built with :mod:`_pe_factory` only; nothing here uses ``pe_rebuilder``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from _pe_factory import SCN_CODE, SCN_DATA, BuiltPE, SectionSpec, build_pe, load_like_windows

MAIN_IMPORTS = {
    "KERNEL32.dll": ["CreateFileW", "HeapAlloc", "CloseHandle"],
    "USER32.dll": ["MessageBoxW", "MessageBoxA"],
}

DLL_EXPORTS = {
    "ntdll.dll": [("RtlAllocateHeap", 0x1000), ("NtClose", 0x1010), ("RtlGetVersion", 0x1020)],
    "KERNEL32.dll": [("CreateFileW", 0x1000), ("CloseHandle", 0x1010), ("GetTickCount", 0x1020), ("HeapAlloc", 0)],
    "USER32.dll": [("MessageBoxW", 0x1000), ("MessageBoxA", 0x1010)],
}
FORWARDERS = {"KERNEL32.dll": {"HeapAlloc": "NTDLL.RtlAllocateHeap"}}


@dataclass
class Process:
    image: bytes
    main: BuiltPE
    main_base: int
    pe32_plus: bool
    dlls: dict[str, tuple[BuiltPE, int, bytes]] = field(default_factory=dict)
    addresses: dict[tuple[str, str], int] = field(default_factory=dict)
    expected: dict[int, tuple[str, str]] = field(default_factory=dict)

    @property
    def pointer_size(self) -> int:
        return 8 if self.pe32_plus else 4

    def regions(self) -> list[tuple[int, bytes]]:
        out = [(self.main_base, self.image)]
        out += [(base, image) for _, base, image in self.dlls.values()]
        return out

    def module_exports(self) -> dict[str, dict[int, str]]:
        """What a debugger would report, forwarders resolved by hand."""
        result: dict[str, dict[int, str]] = {}
        for dll, (built, base, _) in self.dlls.items():
            result[dll] = {base + rva: name for name, rva in built.exports.items()}
        for dll, forwards in FORWARDERS.items():
            for name, target in forwards.items():
                module, function = target.split(".")
                result[dll][self.addresses[(dll, name)]] = name
        return result


def make_process(
    *,
    pe32_plus: bool = True,
    wipe_imports: bool = True,
    main_base: Optional[int] = None,
    imports: Optional[dict[str, list[str]]] = None,
) -> Process:
    imports = MAIN_IMPORTS if imports is None else imports
    if main_base is None:
        main_base = 0x7FF612340000 if pe32_plus else 0x00F00000
    dll_bases = (
        {"ntdll.dll": 0x7FFB00000000, "KERNEL32.dll": 0x7FFA00000000, "USER32.dll": 0x7FF900000000}
        if pe32_plus
        else {"ntdll.dll": 0x77000000, "KERNEL32.dll": 0x76000000, "USER32.dll": 0x75000000}
    )
    process = Process(image=b"", main=None, main_base=main_base, pe32_plus=pe32_plus)  # type: ignore[arg-type]
    for dll, exports in DLL_EXPORTS.items():
        built = build_pe(
            pe32_plus=pe32_plus,
            dll=True,
            sections=[SectionSpec(".text", b"\xC3" * 0x100, 0, SCN_CODE)],
            exports=exports,
            forwarders=FORWARDERS.get(dll),
            export_name=dll,
        )
        base = dll_bases[dll]
        process.dlls[dll] = (built, base, load_like_windows(built, image_base=base))
    for dll, (built, base, _) in process.dlls.items():
        for name, rva in built.exports.items():
            process.addresses[(dll, name)] = base + rva
    for dll, forwards in FORWARDERS.items():
        for name, target in forwards.items():
            module, function = target.split(".")
            target_dll = next(key for key in process.dlls if key.lower().startswith(module.lower()))
            process.addresses[(dll, name)] = process.addresses[(target_dll, function)]

    main = build_pe(
        pe32_plus=pe32_plus,
        sections=[
            SectionSpec(".text", b"\x90" * 0x80 + b"\xC3", 0, SCN_CODE),
            SectionSpec(".data", b"DATA" + bytes(0x40), 0x2000, SCN_DATA),
        ],
        imports=imports,
    )
    process.main = main
    image = bytearray(load_like_windows(main, image_base=main_base))
    fmt = "<Q" if pe32_plus else "<I"
    for (dll, name), rva in main.iat.items():
        struct.pack_into(fmt, image, rva, process.addresses[(dll, name)])
        process.expected[rva] = (dll, name)
    if wipe_imports:
        opt = struct.unpack_from("<I", image, 0x3C)[0] + 24
        directories = opt + (112 if pe32_plus else 96)
        struct.pack_into("<II", image, directories + 8, 0, 0)  # Import
        struct.pack_into("<II", image, directories + 12 * 8, 0, 0)  # IAT
        idata = main.section_rvas[".idata"]
        image[idata : idata + main.import_directory[1]] = bytes(main.import_directory[1])
    process.image = bytes(image)
    return process
