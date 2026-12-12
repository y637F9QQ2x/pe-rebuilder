"""Byte-pattern searches in the executable sections of a memory image.

* :func:`find_slot_references` counts instructions that read a pointer-sized
  memory slot the way compiled code uses an IAT slot: ``call [slot]``,
  ``jmp [slot]``, ``mov reg, [slot]`` and, on x86, ``push [slot]`` and
  ``mov eax, [moffs32]``.  On x64 the operand is RIP-relative, on x86 it is an
  absolute address.
* :func:`find_delay_thunks` finds MSVC delay-load thunks (``lea rax, [slot];
  jmp`` on x64, ``mov eax, slot; jmp`` on x86) and so the stub address that an
  unbound delay-load IAT slot holds.
* :func:`find_nop_stubs` finds a ``ret`` and a ``jmp rax`` usable as the
  "nop" Control Flow Guard check and dispatch functions.

These are linear byte searches, not disassembly: a match inside another
instruction is possible, which is why the results are only used as evidence
(or, for the CFG stubs, where any matching byte sequence behaves correctly).

Every search runs over windows of :data:`SCAN_WINDOW` bytes that overlap by the
longest possible match minus one byte, so no single regular expression or
``find`` call scans a whole large section (which would hold the GIL for
seconds), and the results are the same as one search over the section.
"""

from __future__ import annotations

import re
from typing import Callable, Iterable, Iterator, Optional

from .byte_reader import Buffer
from .constants import SCN_CNT_CODE, SCN_MEM_EXECUTE
from .errors import Cancelled
from .pe_parser import PEHeader

__all__ = [
    "SCAN_WINDOW",
    "executable_spans",
    "find_delay_thunks",
    "find_nop_stubs",
    "find_slot_references",
]

CancelCallback = Callable[[], bool]

SCAN_WINDOW = 1 << 20
"""Start positions searched per C-level call."""

# Byte regular expressions (compiled by the ``re`` module cache), and the
# longest match of each minus one: how far a search must look past its window.
_REFERENCE_64 = rb"(?=(\xFF[\x15\x25]|\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]))"
_REFERENCE_32 = rb"(?=(\xFF[\x15\x25\x35]|\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]|\xA1))"
_REFERENCE_OVERLAP = 1
_THUNK_64 = rb"(?=\x48\x8D\x05(....)[\xE9\xEB])"
_THUNK_64_OVERLAP = 7
_THUNK_32 = rb"(?=\xB8(....)[\xE9\xEB])"
_THUNK_32_OVERLAP = 5
_PADDED_RET = rb"[\xCC\x90]\xC3"
_PADDED_RET_OVERLAP = 1
_JUMP_RAX = b"\xFF\xE0"


def _check(is_cancelled: Optional[CancelCallback]) -> None:
    if is_cancelled is not None and is_cancelled():
        raise Cancelled("code search cancelled")


def _matches(
    pattern: bytes,
    blob: bytes,
    start: int,
    end: int,
    overlap: int,
    is_cancelled: Optional[CancelCallback] = None,
) -> Iterator["re.Match[bytes]"]:
    """``re.finditer(pattern, blob[start:end])`` with positions in ``blob``,
    from searches that each cover :data:`SCAN_WINDOW` start positions and see
    ``overlap`` bytes past them (the longest match minus one), so a match that
    starts in a window is found whole, exactly as one search over the range
    finds it."""
    expression = re.compile(pattern, re.DOTALL)
    position = start
    while position < end:
        _check(is_cancelled)
        stop = min(end, position + SCAN_WINDOW)
        resume = stop
        for match in expression.finditer(blob, position, min(end, stop + overlap)):
            if match.start() >= stop:
                break  # found again, whole, by the next window
            yield match
            resume = max(stop, match.end())
        position = resume


def _find(
    blob: bytes, needle: bytes, start: int, end: int, is_cancelled: Optional[CancelCallback] = None
) -> int:
    """``blob.find(needle, start, end)``, one window at a time."""
    for position in range(start, end, SCAN_WINDOW):
        _check(is_cancelled)
        stop = min(end, position + SCAN_WINDOW)
        found = blob.find(needle, position, min(end, stop + len(needle) - 1))
        if 0 <= found < stop:
            return found
    return -1


def executable_spans(header: PEHeader, image_length: int) -> list[tuple[int, int]]:
    """``(start, end)`` RVAs of the sections that hold code, clipped to the image."""
    spans = []
    for section in header.sections:
        if section.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE):
            start = section.vaddr
            end = min(section.vaddr + section.virtual_extent, image_length)
            if end > start:
                spans.append((start, end))
    return spans


def _s32(raw: bytes) -> int:
    value = int.from_bytes(raw, "little")
    return value - (1 << 32) if value & 0x80000000 else value


def find_slot_references(
    image: Buffer,
    header: PEHeader,
    image_base: int,
    slots: Iterable[int],
    *,
    is_cancelled: Optional[CancelCallback] = None,
) -> dict[int, int]:
    """``{slot RVA: number of referencing instructions}`` for the given slots
    (slots without references are left out).  ``is_cancelled()`` is polled
    between search windows; a true result raises :class:`.errors.Cancelled`."""
    blob = bytes(image)
    wanted = set(slots)
    found: dict[int, int] = {}
    if not wanted:
        return found
    wide = header.pointer_size == 8
    pattern = _REFERENCE_64 if wide else _REFERENCE_32
    for start, end in executable_spans(header, len(blob)):
        for match in _matches(pattern, blob, start, end, _REFERENCE_OVERLAP, is_cancelled):
            opcode = match.group(1)
            operand = match.start() + (1 if opcode == b"\xA1" else 2)
            if operand + 4 > end:
                continue
            displacement = blob[operand : operand + 4]
            if wide:
                target = operand + 4 + _s32(displacement)
            else:
                target = int.from_bytes(displacement, "little") - image_base
            if target in wanted:
                found[target] = found.get(target, 0) + 1
    return found


def find_delay_thunks(
    image: Buffer,
    header: PEHeader,
    image_base: int,
    slots: Iterable[int],
    *,
    is_cancelled: Optional[CancelCallback] = None,
) -> dict[int, int]:
    """``{slot RVA: thunk RVA}`` for MSVC delay-load thunks that load the
    address of one of ``slots`` before jumping to the delay-load helper.  The
    first thunk found for a slot wins."""
    blob = bytes(image)
    wanted = set(slots)
    found: dict[int, int] = {}
    if not wanted:
        return found
    wide = header.pointer_size == 8
    pattern, overlap = (_THUNK_64, _THUNK_64_OVERLAP) if wide else (_THUNK_32, _THUNK_32_OVERLAP)
    length = 7 if wide else 5
    for start, end in executable_spans(header, len(blob)):
        for match in _matches(pattern, blob, start, end, overlap, is_cancelled):
            position = match.start()
            if wide:
                target = position + length + _s32(match.group(1))
            else:
                target = int.from_bytes(match.group(1), "little") - image_base
            if target in wanted and target not in found:
                found[target] = position
    return found


def find_nop_stubs(
    image: Buffer, header: PEHeader, *, is_cancelled: Optional[CancelCallback] = None
) -> tuple[Optional[int], Optional[int]]:
    """RVAs of a ``ret`` (``C3``) and a ``jmp rax`` (``FF E0``) in code, or None.

    A ``ret`` that follows ``int3``/``nop`` padding (the start of a tiny
    function) is preferred."""
    blob = bytes(image)
    ret: Optional[int] = None
    padded: Optional[int] = None
    jump: Optional[int] = None
    for start, end in executable_spans(header, len(blob)):
        if padded is None:
            match = next(_matches(_PADDED_RET, blob, start, end, _PADDED_RET_OVERLAP, is_cancelled), None)
            if match is not None:
                padded = match.start() + 1
        if ret is None:
            position = _find(blob, b"\xC3", start, end, is_cancelled)
            if position >= 0:
                ret = position
        if jump is None:
            position = _find(blob, _JUMP_RAX, start, end, is_cancelled)
            if position >= 0:
                jump = position
    return (padded if padded is not None else ret), jump
