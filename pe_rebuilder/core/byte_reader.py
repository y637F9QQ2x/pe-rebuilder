"""Bounds-checked random-access reader over an immutable byte buffer.

Every accessor validates the requested range before touching the buffer, so a
malformed offset or length surfaces as :class:`ParseError` and never as
``IndexError`` or ``struct.error``.
"""

from __future__ import annotations

import struct
from typing import Union

from .errors import ParseError

__all__ = ["Buffer", "ByteReader", "U16", "U32", "U64"]

Buffer = Union[bytes, bytearray, memoryview]

U16 = struct.Struct("<H")
U32 = struct.Struct("<I")
U64 = struct.Struct("<Q")


def _as_bytes(data: Buffer) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"expected bytes, bytearray or memoryview, not {type(data).__name__}")


class ByteReader:
    """Read little-endian integers, structures and C strings with explicit bounds checks.

    The reader keeps an immutable copy (``bytes`` input is used as is), so later
    changes to a caller's ``bytearray`` cannot affect parsing.
    """

    __slots__ = ("_data", "_size")

    def __init__(self, data: Buffer) -> None:
        self._data = _as_bytes(data)
        self._size = len(self._data)

    def __len__(self) -> int:
        return self._size

    @property
    def data(self) -> bytes:
        return self._data

    def contains(self, offset: int, size: int) -> bool:
        """Return True when ``[offset, offset + size)`` lies inside the buffer."""
        if not isinstance(offset, int) or not isinstance(size, int):
            return False
        return offset >= 0 and size >= 0 and offset + size <= self._size

    def require(self, offset: int, size: int) -> None:
        """Raise :class:`ParseError` unless ``[offset, offset + size)`` is in range."""
        if not isinstance(offset, int) or not isinstance(size, int):
            raise ParseError("offset and size must be integers")
        if offset < 0 or size < 0 or offset + size > self._size:
            raise ParseError(
                f"read of {size} byte(s) at offset {offset:#x} is outside the {self._size:#x}-byte buffer"
            )

    def u8(self, offset: int) -> int:
        self.require(offset, 1)
        return self._data[offset]

    def u16(self, offset: int) -> int:
        self.require(offset, 2)
        return U16.unpack_from(self._data, offset)[0]

    def u32(self, offset: int) -> int:
        self.require(offset, 4)
        return U32.unpack_from(self._data, offset)[0]

    def u64(self, offset: int) -> int:
        self.require(offset, 8)
        return U64.unpack_from(self._data, offset)[0]

    def uint(self, offset: int, size: int) -> int:
        """Unsigned little-endian integer of ``size`` (1, 2, 4 or 8) bytes."""
        if size not in (1, 2, 4, 8):
            raise ParseError(f"unsupported integer size {size}")
        self.require(offset, size)
        return int.from_bytes(self._data[offset : offset + size], "little")

    def unpack(self, layout: struct.Struct, offset: int) -> tuple:
        """Unpack ``layout`` at ``offset`` after checking that it fits."""
        self.require(offset, layout.size)
        return layout.unpack_from(self._data, offset)

    def bytes_at(self, offset: int, size: int) -> bytes:
        self.require(offset, size)
        return self._data[offset : offset + size]

    def cstring(self, offset: int, max_length: int) -> bytes:
        """Return the NUL-terminated string at ``offset`` (terminator excluded).

        The terminator must appear within ``max_length + 1`` bytes and inside the
        buffer; otherwise the string is malformed.
        """
        if not isinstance(max_length, int) or max_length <= 0:
            raise ParseError("cstring max_length must be a positive integer")
        self.require(offset, 1)
        end = min(self._size, offset + max_length + 1)
        terminator = self._data.find(b"\x00", offset, end)
        if terminator < 0:
            raise ParseError(f"unterminated or oversized string at offset {offset:#x}")
        return self._data[offset:terminator]
