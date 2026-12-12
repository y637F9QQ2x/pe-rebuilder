"""The PE image checksum (the ``CheckSum`` field of the optional header).

The algorithm reproduces ``CheckSumMappedFile`` from imagehlp.dll as it behaves
on current Windows (checked against Windows 11 for every parity of field offset
and file length):

* the bytes before the CheckSum field, rounded down to an even count, are summed
  as little-endian 16-bit words;
* the bytes after the field are summed as words starting right after it, with an
  odd leftover byte ignored;
* when the file length is odd, its last byte is added once more as a low byte;
* the sum is folded to 16 bits with end-around carry and the file length added.

For the usual even field offset this is the classic definition: the whole file
summed as words, the field left out, the length added.  The result does not
depend on the value stored in the field, so storing it makes the file verify.
Without valid NT headers the whole file is summed (as ``CheckSumMappedFile``
does).
"""

from __future__ import annotations

import array
import sys
from typing import Optional

from .byte_reader import Buffer
from .constants import DOS_HEADER_SIZE, E_LFANEW_OFFSET, NT_SIGNATURE, OPT_CHECKSUM, PE32_MAGIC, PE32_PLUS_MAGIC
from .errors import ParseError

__all__ = ["checksum_field_offset", "ones_complement_fold", "pe_checksum", "word_sum"]

SUM_CHUNK = 1 << 20
"""Bytes summed per C-level call (even), so a large file does not hold the GIL
for the whole sum."""


def word_sum(data: Buffer) -> int:
    """Plain integer sum of the little-endian 16-bit words of ``data`` (an odd
    trailing byte counts as a word with a zero high byte)."""
    blob = bytes(data)
    if len(blob) % 2:
        blob += b"\x00"
    total = 0
    for offset in range(0, len(blob), SUM_CHUNK):
        words = array.array("H")
        words.frombytes(blob[offset : offset + SUM_CHUNK])
        if sys.byteorder != "little":  # pragma: no cover - big-endian hosts
            words.byteswap()
        total += sum(words)
    return total


def ones_complement_fold(total: int) -> int:
    """Fold an integer word sum to 16 bits with end-around carry.

    This is the value an iterative 16-bit one's-complement sum produces: 0 only
    when every word is 0, otherwise a value in 1..0xFFFF.
    """
    if total <= 0:
        return 0
    return (total - 1) % 0xFFFF + 1


def checksum_field_offset(data: Buffer) -> Optional[int]:
    """Offset of the CheckSum field, or None when ``data`` has no NT headers with
    a PE32/PE32+ optional header."""
    blob = data if isinstance(data, bytes) else bytes(data)
    if len(blob) < DOS_HEADER_SIZE or blob[:2] != b"MZ":
        return None
    e_lfanew = int.from_bytes(blob[E_LFANEW_OFFSET : E_LFANEW_OFFSET + 4], "little")
    optional = e_lfanew + 24
    if optional + OPT_CHECKSUM + 4 > len(blob) or blob[e_lfanew : e_lfanew + 4] != NT_SIGNATURE:
        return None
    magic = int.from_bytes(blob[optional : optional + 2], "little")
    if magic not in (PE32_MAGIC, PE32_PLUS_MAGIC):
        return None
    return optional + OPT_CHECKSUM


def pe_checksum(data: Buffer, checksum_offset: Optional[int] = None) -> int:
    """Checksum of ``data`` as ``CheckSumMappedFile`` computes it.

    ``checksum_offset`` is the offset of the 4-byte CheckSum field; by default it
    is located from the headers, and data without valid NT headers is summed
    completely.
    """
    blob = data if isinstance(data, bytes) else bytes(data)
    size = len(blob)
    if checksum_offset is None:
        checksum_offset = checksum_field_offset(blob)
    if checksum_offset is None:
        total = word_sum(blob)
    else:
        if (
            not isinstance(checksum_offset, int)
            or isinstance(checksum_offset, bool)
            or checksum_offset < 0
            or checksum_offset + 4 > size
        ):
            raise ParseError(f"checksum offset {checksum_offset!r} is outside the {size:#x}-byte input")
        after = checksum_offset + 4
        total = word_sum(blob[: checksum_offset & ~1])
        total += word_sum(blob[after : after + ((size - after) & ~1)])
        if size % 2:
            total += blob[-1]
    return (ones_complement_fold(total) + size) & 0xFFFFFFFF
