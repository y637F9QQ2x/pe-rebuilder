"""Follow API redirection stubs to the export they lead to.

Packers often fill IAT slots with the address of a small stub instead of the
export itself.  :func:`follow_stub` decodes one stub and :func:`trace_stub`
follows a chain of them (up to a few hops) until it reaches an address the
caller recognises.  The idea is the one long familiar from the tracers of
import reconstructors such as ImpREC; this module only decodes the fixed stub
forms listed here, from the instruction encodings in the Intel and AMD
architecture manuals.  Recognised stubs (``disp`` are signed 32-bit
displacements):

* ``E9 rel32`` / ``EB rel8`` - ``jmp`` to a relative target;
* ``FF 25 disp32`` - ``jmp [mem]``: absolute on x86, RIP-relative on x64
  (``jmp [rip+0]`` followed by the 8-byte target included), optionally behind a
  REX prefix;
* ``68 imm32 C3`` - ``push imm32; ret`` (on x64 the immediate is sign-extended,
  and ``68 lo32 C7 44 24 04 hi32 C3`` sets the high half);
* ``mov reg, imm`` followed by ``jmp reg`` or ``push reg; ret``, with 32-bit or
  (``REX.W B8+r``) 64-bit immediates and any general-purpose register.

Up to four leading ``nop`` bytes are skipped.  Memory is read through a caller
supplied ``read(address, size)`` function that may return fewer bytes (or
None) for unreadable memory; exceptions it raises are treated as unreadable
memory.  Nothing here executes code.
"""

from __future__ import annotations

from typing import Callable, Optional

from .byte_reader import Buffer

__all__ = [
    "DEFAULT_TRACE_HOPS",
    "MAX_TRACE_HOPS",
    "MemoryReader",
    "follow_stub",
    "image_reader",
    "trace_stub",
]

MemoryReader = Callable[[int, int], Optional[bytes]]

DEFAULT_TRACE_HOPS = 4
MAX_TRACE_HOPS = 16
_WINDOW = 24
_MAX_NOPS = 4


def _read(read: MemoryReader, address: int, size: int) -> bytes:
    if address < 0 or size <= 0:
        return b""
    try:
        data = read(address, size)
    except Exception:  # the reader belongs to the caller
        return b""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return b""
    return bytes(data[:size])


def _s8(value: int) -> int:
    return value - 0x100 if value & 0x80 else value


def _s32(raw: bytes) -> int:
    value = int.from_bytes(raw, "little")
    return value - (1 << 32) if value & 0x80000000 else value


def _u32(raw: bytes) -> int:
    return int.from_bytes(raw, "little")


def _register_transfer(code: bytes, position: int, register: int, rex_b: bool) -> bool:
    """True when ``code[position:]`` is ``jmp reg`` or ``push reg; ret`` for
    ``register`` (0-7, extended by ``rex_b``)."""
    if rex_b:
        if code[position : position + 1] != b"\x41":
            return False
        position += 1
    if code[position : position + 2] == bytes((0xFF, 0xE0 + register)):
        return True
    return code[position : position + 2] == bytes((0x50 + register, 0xC3))


def follow_stub(read: MemoryReader, address: int, pointer_size: int) -> Optional[int]:
    """Address the stub at ``address`` transfers control to, or None when the
    bytes there are not one of the recognised stubs (see the module docstring)."""
    if pointer_size not in (4, 8) or not isinstance(address, int) or address < 0:
        return None
    mask = (1 << (8 * pointer_size)) - 1
    code = _read(read, address, _WINDOW)
    skip = 0
    while skip < _MAX_NOPS and skip < len(code) and code[skip] == 0x90:
        skip += 1
    code = code[skip:]
    at = address + skip
    if not code:
        return None
    first = code[0]
    if first == 0xE9 and len(code) >= 5:
        return (at + 5 + _s32(code[1:5])) & mask
    if first == 0xEB and len(code) >= 2:
        return (at + 2 + _s8(code[1])) & mask
    prefix = 1 if pointer_size == 8 and 0x40 <= first <= 0x4F else 0
    if code[prefix : prefix + 2] == b"\xFF\x25" and len(code) >= prefix + 6:
        displacement = _s32(code[prefix + 2 : prefix + 6])
        end = at + prefix + 6
        slot = (end + displacement) & mask if pointer_size == 8 else displacement & 0xFFFFFFFF
        value = _read(read, slot, pointer_size)
        return int.from_bytes(value, "little") if len(value) == pointer_size else None
    if first == 0x68 and len(code) >= 6:
        low = _u32(code[1:5])
        if code[5] == 0xC3:
            if pointer_size == 8 and low & 0x80000000:
                return (low | 0xFFFFFFFF00000000) & mask
            return low
        if pointer_size == 8 and code[5:9] == b"\xC7\x44\x24\x04" and len(code) >= 14 and code[13] == 0xC3:
            return (_u32(code[9:13]) << 32) | low
        return None
    if 0xB8 <= first <= 0xBF and len(code) >= 5:
        # mov r32, imm32 (zero-extended on x64)
        if _register_transfer(code, 5, first - 0xB8, False):
            return _u32(code[1:5])
        return None
    if pointer_size == 8 and first in (0x48, 0x49) and len(code) >= 10 and 0xB8 <= code[1] <= 0xBF:
        # mov r64, imm64
        if _register_transfer(code, 10, code[1] - 0xB8, first == 0x49):
            return int.from_bytes(code[2:10], "little")
    return None


def trace_stub(
    read: MemoryReader,
    address: int,
    is_target: Callable[[int], bool],
    pointer_size: int,
    *,
    max_hops: int = DEFAULT_TRACE_HOPS,
) -> Optional[tuple[int, int]]:
    """Follow stubs from ``address`` until ``is_target`` accepts an address.

    Returns ``(target, hops)`` or None when a stub is not recognised, a loop is
    found or ``max_hops`` (at most :data:`MAX_TRACE_HOPS`) is exceeded.
    ``address`` itself is not tested.
    """
    hops_allowed = max(1, min(int(max_hops), MAX_TRACE_HOPS))
    seen = {address}
    current = address
    for hop in range(1, hops_allowed + 1):
        destination = follow_stub(read, current, pointer_size)
        if destination is None or destination in seen:
            return None
        if is_target(destination):
            return destination, hop
        seen.add(destination)
        current = destination
    return None


def image_reader(image: Buffer, image_base: int, external: Optional[MemoryReader] = None) -> MemoryReader:
    """A reader that serves addresses inside ``[image_base, image_base +
    len(image))`` from ``image`` and everything else through ``external`` (if
    given)."""
    blob = bytes(image)
    end = image_base + len(blob)

    def read(address: int, size: int) -> Optional[bytes]:
        if image_base <= address < end:
            return blob[address - image_base : address - image_base + size]
        if external is None:
            return None
        return _read(external, address, size)

    return read
