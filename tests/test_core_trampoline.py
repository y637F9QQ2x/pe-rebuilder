"""Redirection stub decoding and tracing."""

from __future__ import annotations

import struct

import pytest

from pe_rebuilder.core.trampoline import (
    MAX_TRACE_HOPS,
    follow_stub,
    image_reader,
    trace_stub,
)

STUB = 0x7FF7_0000_1000
EXPORT = 0x7FFA_0000_1000


class Memory:
    """Sparse memory for the tracer: ``{address: bytes}``."""

    def __init__(self, blocks):
        self.blocks = dict(blocks)
        self.reads = []

    def __call__(self, address, size):
        self.reads.append((address, size))
        for start, data in self.blocks.items():
            if start <= address < start + len(data):
                return data[address - start : address - start + size]
        return b""


def _rel32(source: int, size: int, target: int) -> bytes:
    return struct.pack("<i", target - (source + size))


@pytest.mark.parametrize(
    "code, pointer_size, expected",
    [
        (b"\xE9" + _rel32(0x401000, 5, 0x76001000), 4, 0x76001000),
        (b"\xEB\x10", 4, 0x401012),
        (b"\xEB\xFE", 4, 0x401000),  # jmp $ (a loop) still decodes; the tracer rejects it
        (b"\x68\x00\x10\x00\x76\xC3", 4, 0x76001000),
        (b"\xB8\x00\x10\x00\x76\xFF\xE0", 4, 0x76001000),  # mov eax, imm; jmp eax
        (b"\xBB\x00\x10\x00\x76\x53\xC3", 4, 0x76001000),  # mov ebx, imm; push ebx; ret
        (b"\x90\x90\xE9" + _rel32(0x401002, 5, 0x76001000), 4, 0x76001000),
    ],
)
def test_x86_stubs(code, pointer_size, expected):
    memory = Memory({0x401000: code + b"\xCC" * 16})
    assert follow_stub(memory, 0x401000, pointer_size) == expected


def test_x86_jmp_through_an_absolute_pointer():
    memory = Memory({0x401000: b"\xFF\x25\x00\x20\x40\x00", 0x402000: struct.pack("<I", 0x76001000)})
    assert follow_stub(memory, 0x401000, 4) == 0x76001000
    assert follow_stub(Memory({0x401000: b"\xFF\x25\x00\x20\x40\x00"}), 0x401000, 4) is None  # pointer unreadable


@pytest.mark.parametrize(
    "code",
    [
        b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", EXPORT),  # jmp [rip+0]; dq target
        b"\x48\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", EXPORT),  # with a REX.W prefix
        b"\x48\xB8" + struct.pack("<Q", EXPORT) + b"\xFF\xE0",  # mov rax, imm64; jmp rax
        b"\x48\xB8" + struct.pack("<Q", EXPORT) + b"\x50\xC3",  # mov rax, imm64; push rax; ret
        b"\x49\xBB" + struct.pack("<Q", EXPORT) + b"\x41\xFF\xE3",  # mov r11, imm64; jmp r11
        b"\x49\xBA" + struct.pack("<Q", EXPORT) + b"\x41\x52\xC3",  # mov r10, imm64; push r10; ret
        b"\x68" + struct.pack("<I", EXPORT & 0xFFFFFFFF) + b"\xC7\x44\x24\x04" + struct.pack("<I", EXPORT >> 32) + b"\xC3",
    ],
)
def test_x64_stubs(code):
    memory = Memory({STUB: code + b"\xCC" * 8})
    assert follow_stub(memory, STUB, 8) == EXPORT


def test_x64_relative_forms_and_sign_extension():
    near = STUB + 0x7000_0000
    memory = Memory({STUB: b"\xE9" + _rel32(STUB, 5, near)})
    assert follow_stub(memory, STUB, 8) == near
    backwards = Memory({STUB: b"\xE9" + _rel32(STUB, 5, STUB - 0x100)})
    assert follow_stub(backwards, STUB, 8) == STUB - 0x100
    assert follow_stub(Memory({STUB: b"\x68\x00\x00\x00\x80\xC3"}), STUB, 8) == 0xFFFFFFFF80000000
    assert follow_stub(Memory({STUB: b"\x68\x00\x10\x00\x00\xC3"}), STUB, 8) == 0x1000
    assert follow_stub(Memory({STUB: b"\xB8\x00\x10\x00\x00\xFF\xE0"}), STUB, 8) == 0x1000  # mov eax zero-extends


def test_x64_rip_relative_pointer_elsewhere():
    pointer = STUB + 0x100
    memory = Memory({STUB: b"\xFF\x25" + struct.pack("<i", pointer - (STUB + 6)), pointer: struct.pack("<Q", EXPORT)})
    assert follow_stub(memory, STUB, 8) == EXPORT


@pytest.mark.parametrize(
    "code, pointer_size",
    [
        (b"", 8),
        (b"\xC3", 8),
        (b"\x90" * 8, 8),  # only nops (more than the four that are skipped)
        (b"\xE9\x00\x00", 4),  # truncated
        (b"\xFF\x15\x00\x00\x00\x00", 8),  # call, not jmp
        (b"\x68\x00\x10\x00\x76\x90", 4),  # push without ret
        (b"\x68\x00\x10\x00\x76\xC7\x44\x24\x04\x00\x00\x00\x00\x90", 8),  # high half without ret
        (b"\xB8\x00\x10\x00\x76\xFF\xE1", 4),  # jmp ecx after mov eax
        (b"\x48\xB8" + bytes(8) + b"\x41\xFF\xE0", 8),  # REX.B jump after a non-extended mov
        (b"\x49\xB8" + bytes(8) + b"\xFF\xE0", 8),  # missing REX.B on the jump
        (b"\x48\xB8\x00", 8),  # truncated mov
        (b"\x48\x89\xC8", 8),  # mov rax, rcx
    ],
)
def test_not_a_stub(code, pointer_size):
    assert follow_stub(Memory({0x1000: code}), 0x1000, pointer_size) is None


def test_bad_arguments_and_broken_readers():
    memory = Memory({0x1000: b"\xEB\x00"})
    assert follow_stub(memory, 0x1000, 2) is None
    assert follow_stub(memory, -1, 8) is None
    assert follow_stub(memory, "x", 8) is None  # type: ignore[arg-type]

    def raising(address, size):
        raise RuntimeError("target is gone")

    assert follow_stub(raising, 0x1000, 8) is None
    assert follow_stub(lambda address, size: "text", 0x1000, 8) is None
    assert follow_stub(lambda address, size: None, 0x1000, 8) is None


def test_trace_follows_chains():
    second = STUB + 0x200
    memory = Memory(
        {
            STUB: b"\xE9" + _rel32(STUB, 5, second),
            second: b"\x48\xB8" + struct.pack("<Q", EXPORT) + b"\xFF\xE0",
        }
    )
    assert trace_stub(memory, STUB, lambda address: address == EXPORT, 8) == (EXPORT, 2)
    assert trace_stub(memory, STUB, lambda address: address == EXPORT, 8, max_hops=1) is None
    assert trace_stub(memory, second, lambda address: address == EXPORT, 8) == (EXPORT, 1)


def test_trace_stops_at_loops_unknown_code_and_the_hop_limit():
    loop = Memory({STUB: b"\xEB\xFE"})
    assert trace_stub(loop, STUB, lambda address: False, 8) is None
    ping = Memory({STUB: b"\xEB\x0E", STUB + 0x10: b"\xEB\xEE"})
    assert trace_stub(ping, STUB, lambda address: False, 8, max_hops=50) is None
    unknown = Memory({STUB: b"\xE9" + _rel32(STUB, 5, STUB + 0x100), STUB + 0x100: b"\xC3"})
    assert trace_stub(unknown, STUB, lambda address: False, 8) is None
    chain = {}
    for index in range(MAX_TRACE_HOPS + 2):
        start = STUB + index * 0x10
        chain[start] = b"\xEB\x0E"
    long_chain = Memory(chain)
    target = STUB + (MAX_TRACE_HOPS + 1) * 0x10
    assert trace_stub(long_chain, STUB, lambda address: address == target, 8, max_hops=1000) is None
    reachable = STUB + MAX_TRACE_HOPS * 0x10
    assert trace_stub(long_chain, STUB, lambda address: address == reachable, 8, max_hops=1000) == (
        reachable,
        MAX_TRACE_HOPS,
    )
    assert trace_stub(long_chain, STUB, lambda address: address == STUB + 0x10, 8, max_hops=0) == (STUB + 0x10, 1)


def test_image_reader_serves_the_image_and_delegates_the_rest():
    outside = Memory({0x5000: b"OUT"})
    read = image_reader(b"IMAGE", 0x1000, outside)
    assert read(0x1000, 5) == b"IMAGE"
    assert read(0x1003, 10) == b"GE"
    assert read(0x5000, 3) == b"OUT"
    assert image_reader(bytearray(b"AB"), 0x1000)(0x5000, 1) is None

    def raising(address, size):
        raise OSError("no")

    assert image_reader(b"AB", 0x1000, raising)(0x5000, 1) == b""
