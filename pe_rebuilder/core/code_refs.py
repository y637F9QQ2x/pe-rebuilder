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
"""

from __future__ import annotations

import re
from typing import Iterable, Optional

from .byte_reader import Buffer
from .constants import SCN_CNT_CODE, SCN_MEM_EXECUTE
from .pe_parser import PEHeader

__all__ = [
    "executable_spans",
    "find_delay_thunks",
    "find_nop_stubs",
    "find_slot_references",
]

# Byte regular expressions (compiled once by the ``re`` module cache).
_REFERENCE_64 = rb"(?=(\xFF[\x15\x25]|\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]))"
_REFERENCE_32 = rb"(?=(\xFF[\x15\x25\x35]|\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]|\xA1))"
_THUNK_64 = rb"(?=\x48\x8D\x05(....)[\xE9\xEB])"
_THUNK_32 = rb"(?=\xB8(....)[\xE9\xEB])"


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
) -> dict[int, int]:
    """``{slot RVA: number of referencing instructions}`` for the given slots
    (slots without references are left out)."""
    blob = bytes(image)
    wanted = set(slots)
    found: dict[int, int] = {}
    if not wanted:
        return found
    wide = header.pointer_size == 8
    pattern = _REFERENCE_64 if wide else _REFERENCE_32
    for start, end in executable_spans(header, len(blob)):
        chunk = blob[start:end]
        for match in re.finditer(pattern, chunk, re.DOTALL):
            position = match.start()
            opcode = match.group(1)
            operand = position + (1 if opcode == b"\xA1" else 2)
            if operand + 4 > len(chunk):
                continue
            displacement = chunk[operand : operand + 4]
            if wide:
                target = start + operand + 4 + _s32(displacement)
            else:
                target = int.from_bytes(displacement, "little") - image_base
            if target in wanted:
                found[target] = found.get(target, 0) + 1
    return found


def find_delay_thunks(image: Buffer, header: PEHeader, image_base: int, slots: Iterable[int]) -> dict[int, int]:
    """``{slot RVA: thunk RVA}`` for MSVC delay-load thunks that load the
    address of one of ``slots`` before jumping to the delay-load helper.  The
    first thunk found for a slot wins."""
    blob = bytes(image)
    wanted = set(slots)
    found: dict[int, int] = {}
    if not wanted:
        return found
    wide = header.pointer_size == 8
    pattern = _THUNK_64 if wide else _THUNK_32
    length = 7 if wide else 5
    for start, end in executable_spans(header, len(blob)):
        chunk = blob[start:end]
        for match in re.finditer(pattern, chunk, re.DOTALL):
            position = match.start()
            if wide:
                target = start + position + length + _s32(match.group(1))
            else:
                target = int.from_bytes(match.group(1), "little") - image_base
            if target in wanted and target not in found:
                found[target] = start + position
    return found


def find_nop_stubs(image: Buffer, header: PEHeader) -> tuple[Optional[int], Optional[int]]:
    """RVAs of a ``ret`` (``C3``) and a ``jmp rax`` (``FF E0``) in code, or None.

    A ``ret`` that follows ``int3``/``nop`` padding (the start of a tiny
    function) is preferred."""
    blob = bytes(image)
    ret: Optional[int] = None
    padded: Optional[int] = None
    jump: Optional[int] = None
    for start, end in executable_spans(header, len(blob)):
        chunk = blob[start:end]
        if padded is None:
            match = re.search(rb"[\xCC\x90]\xC3", chunk)
            if match is not None:
                padded = start + match.start() + 1
        if ret is None:
            position = chunk.find(b"\xC3")
            if position >= 0:
                ret = start + position
        if jump is None:
            position = chunk.find(b"\xFF\xE0")
            if position >= 0:
                jump = start + position
    return (padded if padded is not None else ret), jump
