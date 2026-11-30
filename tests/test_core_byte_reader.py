from __future__ import annotations

import struct

import pytest

from pe_rebuilder.core.byte_reader import ByteReader
from pe_rebuilder.core.errors import ParseError
from pe_rebuilder.core.util import align_down, align_up, is_power_of_two, is_uint


def test_integers_are_little_endian():
    reader = ByteReader(bytes(range(16)))
    assert reader.u8(1) == 1
    assert reader.u16(0) == 0x0100
    assert reader.u32(4) == 0x07060504
    assert reader.u64(8) == 0x0F0E0D0C0B0A0908
    assert reader.uint(2, 2) == 0x0302
    assert reader.uint(0, 8) == reader.u64(0)
    assert reader.unpack(struct.Struct("<HI"), 0) == (0x0100, 0x05040302)
    assert reader.bytes_at(3, 2) == b"\x03\x04"
    assert len(reader) == 16
    assert reader.data == bytes(range(16))


@pytest.mark.parametrize(
    "call",
    [
        lambda r: r.u8(4),
        lambda r: r.u16(3),
        lambda r: r.u32(1),
        lambda r: r.u64(0),
        lambda r: r.bytes_at(2, 3),
        lambda r: r.bytes_at(-1, 1),
        lambda r: r.bytes_at(0, -1),
        lambda r: r.uint(0, 3),
        lambda r: r.uint(1, 4),
        lambda r: r.unpack(struct.Struct("<I"), 1),
        lambda r: r.require("0", 1),
        lambda r: r.u8(1 << 70),
    ],
)
def test_out_of_range_reads_raise_parse_error(call):
    reader = ByteReader(b"\x01\x02\x03\x04")
    with pytest.raises(ParseError):
        call(reader)


def test_contains():
    reader = ByteReader(b"abcd")
    assert reader.contains(0, 4)
    assert reader.contains(4, 0)
    assert not reader.contains(3, 2)
    assert not reader.contains(-1, 1)
    assert not reader.contains("0", 1)


def test_cstring():
    reader = ByteReader(b"abc\x00def\x00ghi")
    assert reader.cstring(0, 10) == b"abc"
    assert reader.cstring(4, 3) == b"def"
    assert reader.cstring(3, 1) == b""
    with pytest.raises(ParseError):
        reader.cstring(4, 2)  # terminator beyond max_length
    with pytest.raises(ParseError):
        reader.cstring(8, 100)  # unterminated at the end of the buffer
    with pytest.raises(ParseError):
        reader.cstring(0, 0)
    with pytest.raises(ParseError):
        reader.cstring(11, 5)


def test_input_types_and_immutability():
    source = bytearray(b"\x01\x00")
    reader = ByteReader(source)
    source[0] = 0xFF
    assert reader.u16(0) == 1  # a copy was taken
    assert ByteReader(memoryview(b"\x02\x00")).u16(0) == 2
    with pytest.raises(TypeError):
        ByteReader("text")  # type: ignore[arg-type]


def test_util_helpers():
    assert [value for value in range(20) if is_power_of_two(value)] == [1, 2, 4, 8, 16]
    assert not is_power_of_two(True)
    assert not is_power_of_two(-4)
    assert not is_power_of_two(2.0)  # type: ignore[arg-type]
    assert is_uint(0, 8) and is_uint(255, 8) and not is_uint(256, 8)
    assert not is_uint(-1, 8) and not is_uint(True, 8) and not is_uint("1", 8)
    assert align_up(0, 0x200) == 0
    assert align_up(1, 0x200) == 0x200
    assert align_up(0x200, 0x200) == 0x200
    assert align_up(5, 3) == 6
    assert align_down(0x3FF, 0x200) == 0x200
    with pytest.raises(ValueError):
        align_up(1, 0)
    with pytest.raises(ValueError):
        align_down(1, -1)
