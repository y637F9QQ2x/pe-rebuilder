"""PE checksum tests.

The known-answer values below were produced by ``CheckSumMappedFile`` from
imagehlp.dll on Windows 11 for the inputs built by :func:`_vector`.  On Windows
the same function is also called live for random inputs.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import random
import struct
import sys

import pytest

from pe_rebuilder.core.checksum import checksum_field_offset, ones_complement_fold, pe_checksum, word_sum
from pe_rebuilder.core.errors import ParseError

SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
"""Read when the module is imported: during the tests SystemRoot points at an empty directory (conftest)."""


def _stream(seed: bytes, size: int) -> bytearray:
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
        counter += 1
    return out[:size]


def _vector(seed: bytes, size: int, lfanew: int, magic: int, field: int) -> bytes:
    data = _stream(seed, size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, lfanew)
    data[lfanew : lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", data, lfanew + 24, magic)
    struct.pack_into("<I", data, lfanew + 24 + 64, field)
    return bytes(data)


def _zero_class(seed: bytes, size: int) -> bytes:
    """A file whose word sum without the CheckSum field is a multiple of 0xFFFF."""
    data = bytearray(_vector(seed, size, 0x80, 0x20B, 0))
    offset = 0x80 + 24 + 64
    total = word_sum(data[:offset]) + word_sum(data[offset + 4 :])
    last = struct.unpack_from("<H", data, size - 2)[0]
    struct.pack_into("<H", data, size - 2, (-(total - last)) % 0xFFFF)
    return bytes(data)


def _no_header() -> bytes:
    data = _stream(b"v5", 0x200)
    data[0:2] = b"ZM"
    return bytes(data)


KNOWN_ANSWERS = [
    ("even offset", lambda: _vector(b"v1", 0x400, 0x80, 0x20B, 0), 0x3BE1),
    ("stored value is ignored", lambda: _vector(b"v1", 0x400, 0x80, 0x20B, 0xDEADBEEF), 0x3BE1),
    ("odd length, PE32", lambda: _vector(b"v2", 0x3FF, 0x80, 0x10B, 0x12345678), 0x5EAC),
    ("odd e_lfanew", lambda: _vector(b"v3", 0x1000, 0x81, 0x20B, 0), 0x10D8),
    ("odd e_lfanew and length", lambda: _vector(b"v4", 0x801, 0xF9, 0x10B, 0xFFFFFFFF), 0x5A0C),
    ("sum is a multiple of 0xFFFF", lambda: _zero_class(b"v6", 0x600), 0x105FF),
    ("no NT headers", _no_header, 0x9BBF),
]


@pytest.mark.parametrize("label, make, expected", KNOWN_ANSWERS, ids=[case[0] for case in KNOWN_ANSWERS])
def test_known_answers_from_checksummappedfile(label, make, expected):
    assert pe_checksum(make()) == expected


def _reference(data: bytes) -> int:
    """Straightforward word-by-word version of the documented algorithm."""
    offset = checksum_field_offset(data)
    size = len(data)
    words = []
    if offset is None:
        padded = data + b"\x00" * (size % 2)
        words = [padded[i] | padded[i + 1] << 8 for i in range(0, len(padded), 2)]
    else:
        first = data[: offset & ~1]
        words += [first[i] | first[i + 1] << 8 for i in range(0, len(first), 2)]
        rest = data[offset + 4 :]
        rest = rest[: len(rest) & ~1]
        words += [rest[i] | rest[i + 1] << 8 for i in range(0, len(rest), 2)]
        if size % 2:
            words.append(data[-1])
    total = 0
    for word in words:
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (total + size) & 0xFFFFFFFF


def test_matches_reference_on_random_inputs():
    rng = random.Random(42)
    for _ in range(300):
        size = rng.randrange(0x40, 0x900)
        data = bytearray(rng.getrandbits(8) for _ in range(size))
        if rng.random() < 0.8:
            lfanew = rng.randrange(0x40, max(0x41, size - 0x60)) if size > 0xA0 else 0x40
            data[0:2] = b"MZ"
            struct.pack_into("<I", data, 0x3C, lfanew)
            if lfanew + 0x60 <= size:
                data[lfanew : lfanew + 4] = b"PE\x00\x00"
                struct.pack_into("<H", data, lfanew + 24, rng.choice([0x10B, 0x20B]))
        assert pe_checksum(bytes(data)) == _reference(bytes(data))


def test_fold_and_word_sum():
    assert ones_complement_fold(0) == 0
    assert ones_complement_fold(-5) == 0
    assert ones_complement_fold(0xFFFF) == 0xFFFF
    assert ones_complement_fold(0x10000) == 1
    assert ones_complement_fold(0x1FFFE) == 0xFFFF
    assert word_sum(b"\x01\x02\x03") == 0x0201 + 0x03
    assert word_sum(bytearray(b"\xff\xff")) == 0xFFFF


def _whole_buffer_word_sum(data: bytes) -> int:
    """word_sum as one array over the whole buffer (the reference)."""
    import array

    padded = data + b"\x00" * (len(data) % 2)
    words = array.array("H")
    words.frombytes(padded)
    if sys.byteorder != "little":  # pragma: no cover - big-endian hosts
        words.byteswap()
    return sum(words)


def test_chunked_word_sum_equals_the_whole_buffer_sum(monkeypatch):
    """The sum runs over 1 MiB slices (so it does not hold the GIL for a whole
    large file); the result must be the one sum over the whole buffer."""
    from pe_rebuilder.core import checksum

    rng = random.Random(42)
    for size in ((1 << 20) - 3, (1 << 20) - 2, (1 << 20) - 1, 1 << 20, (1 << 20) + 1, (1 << 20) + 2, (2 << 20) + 1):
        data = rng.randbytes(size)
        assert word_sum(data) == _whole_buffer_word_sum(data), size
    assert word_sum(b"") == 0
    monkeypatch.setattr(checksum, "SUM_CHUNK", 6)  # many slices, and an odd byte in the last one
    for size in range(0, 40):
        data = rng.randbytes(size)
        assert word_sum(data) == _whole_buffer_word_sum(data), size
        assert pe_checksum(data) == _reference(data)


def test_field_offset_detection():
    data = _vector(b"x", 0x200, 0x80, 0x20B, 0)
    assert checksum_field_offset(data) == 0x80 + 24 + 64
    assert checksum_field_offset(memoryview(data)) == 0x80 + 24 + 64
    assert checksum_field_offset(b"MZ") is None
    assert checksum_field_offset(_vector(b"x", 0x200, 0x80, 0x107, 0)) is None
    broken = bytearray(data)
    broken[0x80:0x84] = b"XX\x00\x00"
    assert checksum_field_offset(bytes(broken)) is None
    far = bytearray(data)
    struct.pack_into("<I", far, 0x3C, 0x1F0)
    assert checksum_field_offset(bytes(far)) is None


def test_explicit_offset():
    data = _vector(b"x", 0x200, 0x80, 0x20B, 0)
    assert pe_checksum(data, 0x80 + 24 + 64) == pe_checksum(data)
    for bad in (-1, len(data) - 3, 1 << 40, True):
        with pytest.raises(ParseError):
            pe_checksum(data, bad)  # type: ignore[arg-type]


@pytest.mark.skipif(sys.platform != "win32", reason="CheckSumMappedFile is a Windows API")
def test_live_checksummappedfile():
    from ctypes import wintypes

    imagehlp = ctypes.WinDLL("imagehlp")
    function = imagehlp.CheckSumMappedFile
    function.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    function.restype = ctypes.c_void_p
    rng = random.Random(42)
    for _ in range(500):
        size = rng.randrange(0x200, 0x1800)
        lfanew = rng.randrange(0x40, 0x100)
        data = _vector(rng.randbytes(8), size, lfanew, rng.choice([0x10B, 0x20B]), rng.getrandbits(32))
        buffer = ctypes.create_string_buffer(data + bytes(8), len(data) + 8)
        header_sum, checksum = wintypes.DWORD(), wintypes.DWORD()
        assert function(ctypes.cast(buffer, ctypes.c_void_p), len(data), ctypes.byref(header_sum), ctypes.byref(checksum))
        assert pe_checksum(data) == checksum.value


@pytest.mark.skipif(not os.environ.get("PE_REBUILDER_REAL_BINARIES"), reason="opt-in: parses uncontrolled system binaries")
@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows system directory")
@pytest.mark.parametrize("name", ["kernel32.dll", "ntdll.dll", "user32.dll"])
def test_system_binaries_have_the_checksum_microsoft_computed(name):
    path = os.path.join(SYSTEM_ROOT, "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} is missing")
    with open(path, "rb") as handle:
        data = handle.read()
    offset = checksum_field_offset(data)
    assert offset is not None
    stored = struct.unpack_from("<I", data, offset)[0]
    assert stored != 0
    assert pe_checksum(data) == stored
