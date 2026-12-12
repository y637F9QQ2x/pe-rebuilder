"""End-to-end checks against the real Windows loader.

Opt-in (set ``PE_REBUILDER_REAL_BINARIES=1``): these tests parse the system DLLs
of the machine they run on, which differ between Windows builds.

A DLL without an entry point is built, loaded with ``LoadLibraryW`` (so the
loader resolves its imports), dumped from memory, stripped of its import
directory like a packer would do, rebuilt from the IAT and loaded again.  The
loader must fill the rebuilt IAT with the same addresses ``GetProcAddress``
returns.  No code of the test DLLs ever runs.
"""

from __future__ import annotations

import ctypes
import os
import platform
import struct
import sys
import uuid

import pytest

from _pe_factory import SCN_CODE, SCN_DATA, SectionSpec, build_pe
from pe_rebuilder.core.exports import build_export_map, parse_exports_from_memory
from pe_rebuilder.core.pe_parser import parse_pe_header
from pe_rebuilder.core.rebuild import rebuild_pe

pytestmark = [
    pytest.mark.skipif(
        sys.platform != "win32" or platform.machine().upper() not in ("AMD64", "X86"),
        reason="needs the Windows loader on x86/x64",
    ),
    pytest.mark.skipif(
        not os.environ.get("PE_REBUILDER_REAL_BINARIES"), reason="opt-in: parses uncontrolled system binaries"
    ),
]

POINTER_SIZE = struct.calcsize("P")
SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
"""Read when the module is imported: during the tests SystemRoot points at an empty directory (conftest)."""
IMPORTS = {
    "KERNEL32.dll": ["GetCurrentProcessId", "GetTickCount", "HeapAlloc", "GetProcAddress", "Sleep"],
    "ntdll.dll": ["RtlGetVersion", "NtClose"],
}


@pytest.fixture(scope="module")
def win():
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LoadLibraryW.argtypes = [wintypes.LPCWSTR]
    kernel32.LoadLibraryW.restype = ctypes.c_void_p
    kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
    kernel32.FreeLibrary.restype = wintypes.BOOL
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = ctypes.c_void_p
    kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    kernel32.GetProcAddress.restype = ctypes.c_void_p
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.ReadProcessMemory.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    return kernel32


def _reader(kernel32):
    process = kernel32.GetCurrentProcess()

    def read(address: int, size: int) -> bytes:
        """Page by page through ReadProcessMemory, so unreadable memory never faults."""
        out = bytearray()
        while size > 0:
            count = min(size, 0x1000 - address % 0x1000)
            buffer = ctypes.create_string_buffer(count)
            done = ctypes.c_size_t(0)
            ok = kernel32.ReadProcessMemory(process, ctypes.c_void_p(address), buffer, count, ctypes.byref(done))
            if not ok or done.value != count:
                break
            out += buffer.raw[:count]
            address += count
            size -= count
        return bytes(out)

    return read


def _load(kernel32, path: str) -> int:
    handle = kernel32.LoadLibraryW(path)
    assert handle, f"LoadLibraryW failed with error {ctypes.get_last_error()}"
    return handle


def _slots(read, base: int, rvas: dict) -> dict:
    fmt = "<Q" if POINTER_SIZE == 8 else "<I"
    return {key: struct.unpack(fmt, read(base + rva, POINTER_SIZE))[0] for key, rva in rvas.items()}


def test_rebuilt_dll_loads_and_its_iat_is_filled(win, tmp_path):
    read = _reader(win)
    built = build_pe(
        pe32_plus=POINTER_SIZE == 8,
        dll=True,
        sections=[SectionSpec(".text", b"\xCC" * 0x40, 0, SCN_CODE), SectionSpec(".data", bytes(0x80), 0, SCN_DATA)],
        imports=IMPORTS,
    )
    original = tmp_path / f"original_{uuid.uuid4().hex[:8]}.dll"
    original.write_bytes(built.data)
    expected = {}
    for dll, names in IMPORTS.items():
        module = win.GetModuleHandleW(dll)
        for name in names:
            expected[(dll, name)] = win.GetProcAddress(module, name.encode())
            assert expected[(dll, name)]

    first = _load(win, str(original))
    second = None
    try:
        header = parse_pe_header(read(first, 0x1000))
        assert header.image_base == first  # the loader records the actual base in memory
        assert _slots(read, first, built.iat) == expected
        dump = bytearray(read(first, header.size_of_image))
        assert len(dump) == header.size_of_image

        modules = []
        for name in ("kernel32.dll", "ntdll.dll", "kernelbase.dll"):
            base = win.GetModuleHandleW(name)
            if base:
                label = {"kernel32.dll": "KERNEL32.dll"}.get(name, name)
                modules.append(parse_exports_from_memory(read, base, module_name=label))
        exports = build_export_map(modules)

        directories = header.optional_header_offset + (112 if POINTER_SIZE == 8 else 96)
        struct.pack_into("<II", dump, directories + 8, 0, 0)  # Import directory gone
        struct.pack_into("<II", dump, directories + 12 * 8, 0, 0)  # IAT directory gone
        result = rebuild_pe(bytes(dump), exports, first)
        assert {(entry.module.lower(), entry.name) for entry in result.imports} == {
            (dll.lower(), name) for dll, name in expected
        }  # HeapAlloc (forwarded to ntdll) is still attributed to KERNEL32
        rebuilt = tmp_path / f"rebuilt_{uuid.uuid4().hex[:8]}.dll"
        rebuilt.write_bytes(result.data)
        second = _load(win, str(rebuilt))
        assert _slots(read, second, built.iat) == expected
    finally:
        if second:
            win.FreeLibrary(second)
        win.FreeLibrary(first)


def test_in_memory_exports_match_getprocaddress(win):
    read = _reader(win)
    names = ("kernel32.dll", "kernelbase.dll", "ntdll.dll")
    handles = {name: win.GetModuleHandleW(name) for name in names}
    modules = [parse_exports_from_memory(read, handles[name], module_name=name) for name in names if handles[name]]
    merged = build_export_map(modules)
    for module in modules:
        checked = 0
        for label, address in sorted(module.symbols.items()):
            if label.startswith("#"):
                continue
            assert win.GetProcAddress(handles[module.name], label.encode()) == address, label
            checked += 1
        assert checked > 100
        resolved = 0
        for label, target in sorted(module.forwarders.items()):
            if label.startswith("#"):
                continue
            address = win.GetProcAddress(handles[module.name], label.encode())
            if address and merged[module.name].get(address) is not None:
                resolved += 1
        if module.forwarders:
            assert resolved > 0


@pytest.mark.parametrize("name", ["kernel32.dll", "user32.dll"])
def test_system_dll_from_disk_rebuilds(name, tmp_path):
    path = os.path.join(SYSTEM_ROOT, "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} is missing")
    from pe_rebuilder.core.layout import map_pe, unmap_pe

    with open(path, "rb") as handle:
        data = handle.read()
    header = parse_pe_header(data)
    rebuilt = unmap_pe(map_pe(data))
    out = parse_pe_header(rebuilt)
    assert [(s.name, s.vaddr, s.virtual_extent) for s in out.sections] == [
        (s.name, s.vaddr, s.virtual_extent) for s in header.sections
    ]
    assert out.size_of_image == header.size_of_image


def _system_exports(win, read, names):
    modules = []
    for name in names:
        base = win.GetModuleHandleW(name)
        if base:
            label = {"kernel32.dll": "KERNEL32.dll"}.get(name, name)
            modules.append(parse_exports_from_memory(read, base, module_name=label))
    return modules


def _load_dump(win, tmp_path, read):
    built = build_pe(
        pe32_plus=POINTER_SIZE == 8,
        dll=True,
        sections=[SectionSpec(".text", b"\xCC" * 0x40, 0, SCN_CODE), SectionSpec(".data", bytes(0x80), 0, SCN_DATA)],
        imports=IMPORTS,
    )
    original = tmp_path / f"original_{uuid.uuid4().hex[:8]}.dll"
    original.write_bytes(built.data)
    expected = {}
    for dll, names in IMPORTS.items():
        module = win.GetModuleHandleW(dll)
        for name in names:
            expected[(dll, name)] = win.GetProcAddress(module, name.encode())
    handle = _load(win, str(original))
    header = parse_pe_header(read(handle, 0x1000))
    dump = bytearray(read(handle, header.size_of_image))
    return built, handle, header, dump, expected


def test_redirected_imports_are_traced_through_stubs_in_private_memory(win, tmp_path):
    from pe_rebuilder.core.exports import build_export_index

    read = _reader(win)
    built, first, header, dump, expected = _load_dump(win, tmp_path, read)
    second = None
    stubs = ctypes.create_string_buffer(16 * len(expected))
    try:
        base = ctypes.addressof(stubs)
        fmt = "<Q" if POINTER_SIZE == 8 else "<I"
        for index, (key, rva) in enumerate(sorted(built.iat.items(), key=lambda item: item[1])):
            target = expected[key]
            if POINTER_SIZE == 8:
                code = b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", target)  # jmp [rip+0]; dq target
            else:
                code = b"\x68" + struct.pack("<I", target) + b"\xC3"  # push target; ret
            ctypes.memmove(base + 16 * index, code, len(code))
            struct.pack_into(fmt, dump, rva, base + 16 * index)  # every IAT slot points to a stub
        directories = header.optional_header_offset + (112 if POINTER_SIZE == 8 else 96)
        struct.pack_into("<II", dump, directories + 8, 0, 0)
        struct.pack_into("<II", dump, directories + 12 * 8, 0, 0)
        index = build_export_index(_system_exports(win, read, ("kernel32.dll", "ntdll.dll", "kernelbase.dll")))
        result = rebuild_pe(
            bytes(dump), index, first, memory_reader=read, private_ranges=[(base, base + len(stubs))]
        )
        assert {entry.source for entry in result.imports} == {"traced"}
        assert {(entry.module.lower(), entry.name) for entry in result.imports} == {
            (dll.lower(), name) for dll, name in expected
        }
        rebuilt = tmp_path / f"traced_{uuid.uuid4().hex[:8]}.dll"
        rebuilt.write_bytes(result.data)
        second = _load(win, str(rebuilt))
        assert _slots(read, second, built.iat) == expected
    finally:
        if second:
            win.FreeLibrary(second)
        win.FreeLibrary(first)


def test_a_hooked_slot_is_named_by_the_import_directory_in_memory(win, tmp_path):
    read = _reader(win)
    built, first, header, dump, expected = _load_dump(win, tmp_path, read)
    second = None
    try:
        fmt = "<Q" if POINTER_SIZE == 8 else "<I"
        hooked = built.iat[("KERNEL32.dll", "Sleep")]
        struct.pack_into(fmt, dump, hooked, first + 0x1000)  # a hook into our own code
        exports = build_export_map(_system_exports(win, read, ("kernel32.dll", "ntdll.dll", "kernelbase.dll")))
        result = rebuild_pe(bytes(dump), exports, first)
        sources = {entry.rva: entry.source for entry in result.imports}
        assert sources[hooked] == "directory"
        assert {(entry.module.lower(), entry.name) for entry in result.imports} == {
            (dll.lower(), name) for dll, name in expected
        }
        rebuilt = tmp_path / f"hooked_{uuid.uuid4().hex[:8]}.dll"
        rebuilt.write_bytes(result.data)
        second = _load(win, str(rebuilt))
        assert _slots(read, second, built.iat) == expected
    finally:
        if second:
            win.FreeLibrary(second)
        win.FreeLibrary(first)


def test_forwarded_com_functions_are_attributed_to_ole32(win):
    from pe_rebuilder.core.exports import build_export_index
    from pe_rebuilder.core.iat_scan import scan_iat

    read = _reader(win)
    ole32 = win.LoadLibraryW("ole32.dll")
    combase = win.GetModuleHandleW("combase.dll")
    if not ole32 or not combase:
        pytest.skip("ole32/combase are not available")
    try:
        names = ("CoCreateInstance", "CoInitializeEx", "CoUninitialize", "CoTaskMemFree")
        addresses = [win.GetProcAddress(ole32, name.encode()) for name in names]
        assert all(addresses)
        modules = _system_exports(win, read, ("ole32.dll", "combase.dll", "kernelbase.dll", "ntdll.dll"))
        index = build_export_index(modules)
        if not any(address in index.forwarded.get("ole32.dll", ()) for address in addresses):
            pytest.skip("these functions are not forwarded from ole32 on this Windows version")
        image = bytearray(0x2000)
        fmt = "<Q" if POINTER_SIZE == 8 else "<I"
        for position, address in enumerate(addresses):
            struct.pack_into(fmt, image, 0x1000 + position * POINTER_SIZE, address)
        entries = scan_iat(bytes(image), index, 0x10000000, pointer_size=POINTER_SIZE)
        assert [(entry.module, entry.name) for entry in entries] == [("ole32.dll", name) for name in names]
    finally:
        win.FreeLibrary(ole32)
