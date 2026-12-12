"""Cross-checks against pefile, an independent PE parser (skipped when it is not installed)."""

from __future__ import annotations

import os
import sys

import pytest

from _scenario import make_process
from pe_rebuilder.core.checksum import pe_checksum
from pe_rebuilder.core.exports import parse_exports
from pe_rebuilder.core.import_builder import parse_imports
from pe_rebuilder.core.pe_parser import parse_pe_header
from pe_rebuilder.core.rebuild import RebuildOptions, rebuild_pe

pefile = pytest.importorskip("pefile")
SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
"""Read when the module is imported: during the tests SystemRoot points at an empty directory (conftest)."""


def _pefile_imports(pe) -> list[tuple[int, str, str]]:
    result = []
    for descriptor in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for item in descriptor.imports:
            name = item.name.decode() if item.name else f"#{item.ordinal}"
            result.append((item.address - pe.OPTIONAL_HEADER.ImageBase, descriptor.dll.decode(), name))
    return sorted(result)


@pytest.mark.parametrize("pe32_plus", [True, False])
@pytest.mark.parametrize("trim", [False, True])
def test_rebuilt_files_parse_identically_in_pefile(pe32_plus, trim):
    process = make_process(pe32_plus=pe32_plus)
    result = rebuild_pe(process.image, process.module_exports(), process.main_base,
                        options=RebuildOptions(trim_trailing_zeros=trim))
    pe = pefile.PE(data=result.data)
    assert pe.OPTIONAL_HEADER.CheckSum == pe.generate_checksum() == pe_checksum(result.data)
    assert pe.OPTIONAL_HEADER.ImageBase == process.main_base
    assert pe.OPTIONAL_HEADER.SizeOfImage == result.header.size_of_image
    assert _pefile_imports(pe) == sorted(
        (rva, module, name) for rva, (module, name) in process.expected.items()
    )
    ours = [(s.name, s.vaddr, s.vsize, s.raw_offset, s.raw_size) for s in result.header.sections]
    theirs = [
        (s.Name.rstrip(b"\x00").decode("latin-1"), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
        for s in pe.sections
    ]
    assert ours == theirs
    assert not [warning for warning in pe.get_warnings() if "import" in warning.lower()]


@pytest.mark.skipif(not os.environ.get("PE_REBUILDER_REAL_BINARIES"), reason="opt-in: parses uncontrolled system binaries")
@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows system directory")
@pytest.mark.parametrize("name", ["kernel32.dll", "ntdll.dll", "user32.dll", "kernelbase.dll", "notepad.exe"])
def test_system_binaries_match_pefile(name):
    path = os.path.join(SYSTEM_ROOT, "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} is missing")
    with open(path, "rb") as handle:
        data = handle.read()
    pe = pefile.PE(data=data)
    header = parse_pe_header(data)
    assert header.image_base == pe.OPTIONAL_HEADER.ImageBase
    assert header.entry_point == pe.OPTIONAL_HEADER.AddressOfEntryPoint
    assert header.size_of_image == pe.OPTIONAL_HEADER.SizeOfImage
    assert header.checksum == pe.OPTIONAL_HEADER.CheckSum == pe_checksum(data)
    assert [(s.vaddr, s.vsize, s.raw_offset, s.raw_size) for s in header.sections] == [
        (s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections
    ]
    ours = sorted((entry.rva, entry.module, entry.name) for entry in parse_imports(data, header))
    assert ours == _pefile_imports(pe)
    exports = parse_exports(data, header=header)
    theirs: dict[int, set[str]] = {}
    forwarded = set()
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for symbol in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            label = symbol.name.decode() if symbol.name else f"#{symbol.ordinal}"
            if symbol.forwarder is not None:
                forwarded.add(label)
            elif symbol.address:
                theirs.setdefault(pe.OPTIONAL_HEADER.ImageBase + symbol.address, set()).add(label)
    assert set(exports.exports) == set(theirs)
    for address, label in exports.exports.items():
        assert label in theirs[address]
    assert {label for label in exports.forwarders if not label.startswith("#")} == {
        label for label in forwarded if not label.startswith("#")
    }
