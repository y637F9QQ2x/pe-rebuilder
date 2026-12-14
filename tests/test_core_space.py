from __future__ import annotations

import tracemalloc

import pytest

from _pe_factory import (
    SCN_CODE,
    SCN_DATA,
    SHARED_EXPORT_TARGET,
    SHARED_FIRST_RVA,
    SHARED_RAW_OFFSET,
    SectionSpec,
    build_pe,
    shared_raw_data_pe,
)
from pe_rebuilder.core.errors import ParseError
from pe_rebuilder.core.exports import parse_exports
from pe_rebuilder.core.pe_parser import parse_pe_header
from pe_rebuilder.core.space import MAX_READ_SIZE, CallbackSpace, RegionSpace

MIB = 1024 * 1024


def _peak(function, *args, **kwargs):
    """``(result, peak traced bytes)`` of one call."""
    tracemalloc.start()
    try:
        result = function(*args, **kwargs)
        return result, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_region_reads_and_zero_tail():
    space = RegionSpace([(0x1000, 0x20, b"ABCD\x00EF"), (0x2000, 4, b"\x01\x02\x03\x04")])
    assert space.read(0x1000, 4) == b"ABCD"
    assert space.read(0x1006, 4) == b"F\x00\x00\x00"  # past the data: zeros
    assert space.read(0x101C, 4) == bytes(4)
    assert space.u32(0x2000) == 0x04030201
    assert space.u16(0x2002) == 0x0403
    assert space.ptr(0x2000, 4) == 0x04030201
    assert space.read(0x1000, 0) == b""
    assert space.cstring(0x1000, 16) == b"ABCD"
    assert space.cstring(0x1005, 16) == b"EF"  # terminated by the zero tail
    assert space.cstring(0x1010, 16) == b""
    assert space.regions == [(0x1000, 0x20), (0x2000, 4)]
    with pytest.raises(ParseError):
        space.read(0x101E, 4)  # crosses the region end
    with pytest.raises(ParseError):
        space.read(0x0FFF, 1)
    with pytest.raises(ParseError):
        space.read(0x3000, 1)
    with pytest.raises(ParseError):
        space.read(-1, 1)
    with pytest.raises(ParseError):
        space.read(0x1000, MAX_READ_SIZE + 1)
    with pytest.raises(ParseError):
        space.read("x", 1)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        space.ptr(0x2000, 3)
    with pytest.raises(ParseError):
        space.u64(0x2000)


def test_region_cstring_limits():
    space = RegionSpace([(0, 8, b"ABCDEFGH")])
    with pytest.raises(ParseError):
        space.cstring(0, 4)
    with pytest.raises(ParseError):
        space.cstring(0, 100)  # region ends without a terminator
    with pytest.raises(ParseError):
        space.cstring(0, 0)
    tail = RegionSpace([(0, 16, b"ABCDEFGH")])
    assert tail.cstring(0, 100) == b"ABCDEFGH"
    assert tail.cstring(2, 7) == b"CDEFGH"
    with pytest.raises(ParseError):
        tail.cstring(0, 7)


def test_overlapping_regions_are_clipped():
    space = RegionSpace([(0x100, 0x100, b"B" * 0x100), (0, 0x180, b"A" * 0x180), (0x100, 0x10, b"C" * 0x10)])
    assert space.read(0x17F, 1) == b"A"
    assert space.read(0x180, 1) == b"B"
    assert space.regions == [(0, 0x180), (0x180, 0x80)]
    assert RegionSpace([(0, 0, b"")]).regions == []
    with pytest.raises(ParseError):
        RegionSpace([(-1, 4, b"")])


def test_file_space_maps_sections():
    built = build_pe(
        sections=[SectionSpec(".text", b"\xC3" * 0x10, 0, SCN_CODE), SectionSpec(".data", b"XYZ", 0x2000, SCN_DATA)]
    )
    header = parse_pe_header(built.data)
    space = RegionSpace.for_file(built.data, header)
    data_rva = built.section_rvas[".data"]
    assert space.read(data_rva, 3) == b"XYZ"
    assert space.read(data_rva + 0x1000, 4) == bytes(4)  # virtual-only part
    assert space.read(0, 2) == b"MZ"
    assert RegionSpace.for_file(built.data).read(data_rva, 3) == b"XYZ"
    assert RegionSpace.for_mapped(b"MZ\x00\x01").u16(2) == 0x0100


@pytest.mark.parametrize("distinct_vas", [False, True], ids=["same-rva", "consecutive-rvas"])
def test_sections_sharing_raw_data_do_not_copy_the_file_per_section(distinct_vas):
    """1024 section headers that all map the same 1 MiB of file data once
    needed a copy each (about 1 GiB); the regions now share the file."""
    size = MIB
    data = shared_raw_data_pe(size, distinct_vas=distinct_vas)
    header = parse_pe_header(data)
    assert len(header.sections) == 1024
    space, peak = _peak(RegionSpace.for_file, data, header)
    assert peak < 4 * MIB
    stride = size if distinct_vas else 0
    for index in (0, 1, 511, 1023):
        rva = SHARED_FIRST_RVA + index * stride
        assert space.read(rva, 16) == data[SHARED_RAW_OFFSET : SHARED_RAW_OFFSET + 16]
        assert space.read(rva + 0x8000, 8) == data[SHARED_RAW_OFFSET + 0x8000 : SHARED_RAW_OFFSET + 0x8008]
        assert space.read(rva + size - SHARED_RAW_OFFSET, 16) == bytes(16)  # past the raw data: zeros
        assert space.cstring(rva + size - SHARED_RAW_OFFSET - 4, 16) == b"TAIL"  # ended by the zero tail
    module, peak = _peak(parse_exports, data, base=0x10000000)
    assert peak < 4 * MIB
    assert module.exports == {0x10000000 + SHARED_EXPORT_TARGET: "Probe"} and module.dll_name == "probe.dll"


def test_mutable_region_data_is_copied_once_and_not_held():
    buffer = bytearray(b"ABCD\x00")
    space = RegionSpace([(0x1000, 8, buffer)])
    buffer[0:4] = b"WXYZ"
    buffer += b"more"  # resizing works: the space keeps no view of the caller's buffer
    assert space.read(0x1000, 4) == b"ABCD" and space.cstring(0x1000, 8) == b"ABCD"
    writable = memoryview(bytearray(b"EFGH"))
    from_view = RegionSpace([(0, 4, writable)])
    writable[0:1] = b"X"
    assert from_view.read(0, 4) == b"EFGH"
    shared = RegionSpace([(0, 4, memoryview(b"IJKL")), (4, 4, memoryview(b"MNOPQR")[2:])])
    assert shared.read(0, 4) + shared.read(4, 4) == b"IJKLOPQR"
    assert isinstance(space.read(0x1000, 2), bytes) and isinstance(space.cstring(0x1000, 8), bytes)


def test_region_cstring_longer_than_the_first_probe():
    name = b"N" * 0x300
    space = RegionSpace([(0x1000, 0x400, name + b"\x00rest")])
    assert space.cstring(0x1000, 0x400) == name
    assert space.cstring(0x1100, 0x400) == name[0x100:]
    with pytest.raises(ParseError, match="oversized"):
        space.cstring(0x1000, 0x2FF)  # the terminator lies past max_length
    tail = RegionSpace([(0, 0x1000, name)])
    assert tail.cstring(0, 0x400) == name  # the zero-filled tail terminates it
    assert tail.cstring(0x2F0, 0x400) == name[0x2F0:]


def test_callback_space_pages_and_cache():
    memory = {0x10000 + index: index & 0xFF for index in range(0x3000)}
    calls = []

    def read(address, size):
        calls.append((address, size))
        return bytes(memory[address + offset] for offset in range(size) if address + offset in memory)

    space = CallbackSpace(read, 0x10000, size_limit=0x5000)
    assert space.base == 0x10000
    assert space.read(0xFFE, 4) == bytes([0xFE, 0xFF, 0x00, 0x01])
    assert space.read(0x10, 2) == bytes([0x10, 0x11])
    assert calls == [(0x10000, 0x1000), (0x11000, 0x1000)]  # pages fetched once
    with pytest.raises(ParseError, match="not readable"):
        space.read(0x2FFE, 4)  # runs into unmapped memory
    with pytest.raises(ParseError, match="limit"):
        space.read(0x4FFF, 2)
    memory[0x10000 + 0x2000] = 0x41  # page 2 is already cached: the change is not seen
    assert space.cstring(0x2000, 10) == b""
    assert space.cstring(0x20FE, 10) == b"\xfe\xff"


def test_callback_space_strings():
    blob = b"name\x00" + b"A" * 0x1FF0 + b"\x00"

    def read(address, size):
        offset = address - 0x400000
        return blob[offset : offset + size]

    space = CallbackSpace(read, 0x400000, size_limit=len(blob) + 0x100, page_size=0x1000)
    assert space.cstring(0, 16) == b"name"
    assert space.cstring(5, 0x2000) == b"A" * 0x1FF0  # crosses pages
    with pytest.raises(ParseError, match="oversized"):
        space.cstring(5, 0x100)
    with pytest.raises(ParseError, match="not readable"):
        space.cstring(len(blob), 16)
    with pytest.raises(ParseError):
        space.cstring(0, 0)


def test_callback_space_errors():
    def failing(address, size):
        raise RuntimeError("device error")

    with pytest.raises(ParseError, match="device error"):
        CallbackSpace(failing, 0).read(0, 1)
    with pytest.raises(ParseError, match="not bytes"):
        CallbackSpace(lambda a, s: "text", 0).read(0, 1)  # type: ignore[arg-type,return-value]
    assert CallbackSpace(lambda a, s: None, 0, size_limit=0x10).read(0, 0) == b""
    with pytest.raises(ParseError):
        CallbackSpace(lambda a, s: None, 0).read(0, 1)
    with pytest.raises(TypeError):
        CallbackSpace(None, 0)  # type: ignore[arg-type]
    for kwargs in ({"base": -1}, {"base": 1 << 64}, {"base": 0, "size_limit": 0}, {"base": 0, "page_size": 3}):
        with pytest.raises(ParseError):
            CallbackSpace(lambda a, s: b"", **kwargs)  # type: ignore[arg-type]
    space = CallbackSpace(lambda a, s: bytes(s), (1 << 64) - 0x1000)
    assert space.read(0xFF0, 0x10) == bytes(0x10)
    with pytest.raises(ParseError):
        space.read(0xFF0, 0x20)
    with pytest.raises(ParseError):
        space.cstring(0x1000, 4)


def test_callback_space_cache_is_bounded():
    calls = []

    def read(address, size):
        calls.append(address)
        return bytes(size)

    space = CallbackSpace(read, 0, size_limit=0x10000, max_cached_pages=2)
    for page in (0, 1, 2, 0):
        space.read(page * 0x1000, 1)
    assert calls == [0, 0x1000, 0x2000, 0]
