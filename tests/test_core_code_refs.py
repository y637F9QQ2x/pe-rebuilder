"""Byte-pattern searches in executable sections."""

from __future__ import annotations

import random
import re
import struct

import pytest

from _images import Image, rip_disp
from _pe_factory import SCN_CODE, SectionSpec
from pe_rebuilder.core import code_refs
from pe_rebuilder.core.code_refs import executable_spans, find_delay_thunks, find_nop_stubs, find_slot_references
from pe_rebuilder.core.errors import Cancelled
from pe_rebuilder.core.pe_parser import parse_pe_header


def _header(image: Image):
    return parse_pe_header(image.bytes())


def test_x64_references_are_rip_relative():
    image = Image()
    text, rdata = image.rva[".text"], image.rva[".rdata"]
    slot_a, slot_b, slot_c = rdata, rdata + 8, rdata + 16
    image.write(text, b"\xFF\x15" + rip_disp(text + 6, slot_a))  # call [rip+...]
    image.write(text + 0x10, b"\x48\xFF\x25" + rip_disp(text + 0x10 + 7, slot_a))  # rex jmp [rip+...]
    image.write(text + 0x20, b"\x48\x8B\x05" + rip_disp(text + 0x20 + 7, slot_b))  # mov rax, [rip+...]
    image.write(text + 0x30, b"\x4C\x8B\x1D" + rip_disp(text + 0x30 + 7, slot_b))  # mov r11, [rip+...]
    image.write(text + 0x40, b"\x8B\x0D" + rip_disp(text + 0x40 + 6, rdata + 0x100))  # not a wanted slot
    found = find_slot_references(image.bytes(), _header(image), image.base, [slot_a, slot_b, slot_c])
    assert found == {slot_a: 2, slot_b: 2}
    assert find_slot_references(image.bytes(), _header(image), image.base, []) == {}


def test_x86_references_are_absolute():
    image = Image(pe32_plus=False)
    text, rdata = image.rva[".text"], image.rva[".rdata"]
    slot = rdata + 4
    va = struct.pack("<I", image.base + slot)
    image.write(text, b"\xFF\x15" + va)  # call [abs]
    image.write(text + 0x10, b"\xFF\x35" + va)  # push [abs]
    image.write(text + 0x20, b"\xA1" + va)  # mov eax, [abs]
    image.write(text + 0x30, b"\x8B\x3D" + va)  # mov edi, [abs]
    found = find_slot_references(image.bytes(), _header(image), image.base, [slot])
    assert found == {slot: 4}


def test_only_code_sections_are_searched_and_truncated_operands_are_ignored():
    image = Image()
    rdata, data = image.rva[".rdata"], image.rva[".data"]
    image.write(data, b"\xFF\x15" + rip_disp(data + 6, rdata))  # in a data section: ignored
    header = _header(image)
    assert find_slot_references(image.bytes(), header, image.base, [rdata]) == {}
    text = image.rva[".text"]
    end = text + 0x400
    image.write(end - 3, b"\xFF\x15\x00")  # the operand would run past the section
    assert find_slot_references(image.bytes(), header, image.base, [rdata]) == {}
    assert executable_spans(header, len(image.data)) == [(text, text + 0x400)]
    assert executable_spans(header, text + 0x10) == [(text, text + 0x10)]
    assert executable_spans(header, 0) == []


def test_delay_load_thunks():
    image = Image()
    text, data = image.rva[".text"], image.rva[".data"]
    slots = [data, data + 8, data + 16]
    for index, slot in enumerate(slots[:2]):
        position = text + 0x40 + 12 * index
        image.write(position, b"\x48\x8D\x05" + rip_disp(position + 7, slot) + b"\xE9" + bytes(4))
    position = text + 0x100
    image.write(position, b"\x48\x8D\x05" + rip_disp(position + 7, slots[2]) + b"\x90")  # not followed by a jmp
    found = find_delay_thunks(image.bytes(), _header(image), image.base, slots)
    assert found == {slots[0]: text + 0x40, slots[1]: text + 0x4C}
    assert find_delay_thunks(image.bytes(), _header(image), image.base, []) == {}

    small = Image(pe32_plus=False)
    text, data = small.rva[".text"], small.rva[".data"]
    small.write(text + 8, b"\xB8" + struct.pack("<I", small.base + data) + b"\xEB\x10")
    small.write(text + 0x20, b"\xB8" + struct.pack("<I", small.base + data) + b"\xE9" + bytes(4))  # second thunk: first wins
    assert find_delay_thunks(small.bytes(), _header(small), small.base, [data]) == {data: text + 8}


def test_nop_stubs():
    image = Image()
    text = image.rva[".text"]
    header = _header(image)
    image.write(text, bytes(0x400))
    assert find_nop_stubs(image.bytes(), header) == (None, None)
    image.write(text + 0x10, b"\x55\xC3")  # a ret inside other code
    assert find_nop_stubs(image.bytes(), header) == (text + 0x11, None)
    image.write(text + 0x20, b"\xCC\xC3\xFF\xE0")
    assert find_nop_stubs(image.bytes(), header) == (text + 0x21, text + 0x22)


# ------------------------------------- the whole-section searches, as a reference

_OLD_REFERENCE_64 = rb"(?=(\xFF[\x15\x25]|\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]))"
_OLD_REFERENCE_32 = rb"(?=(\xFF[\x15\x25\x35]|\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]|\xA1))"
_OLD_THUNK_64 = rb"(?=\x48\x8D\x05(....)[\xE9\xEB])"
_OLD_THUNK_32 = rb"(?=\xB8(....)[\xE9\xEB])"


def _s32(raw: bytes) -> int:
    return struct.unpack("<i", raw)[0]


def _old_slot_references(blob, header, image_base, wanted):
    found = {}
    wide = header.pointer_size == 8
    for start, end in executable_spans(header, len(blob)):
        chunk = blob[start:end]
        for match in re.finditer(_OLD_REFERENCE_64 if wide else _OLD_REFERENCE_32, chunk, re.DOTALL):
            operand = match.start() + (1 if match.group(1) == b"\xA1" else 2)
            if operand + 4 > len(chunk):
                continue
            displacement = chunk[operand : operand + 4]
            target = start + operand + 4 + _s32(displacement) if wide else int.from_bytes(displacement, "little") - image_base
            if target in wanted:
                found[target] = found.get(target, 0) + 1
    return found


def _old_delay_thunks(blob, header, image_base, wanted):
    found = {}
    wide = header.pointer_size == 8
    for start, end in executable_spans(header, len(blob)):
        chunk = blob[start:end]
        for match in re.finditer(_OLD_THUNK_64 if wide else _OLD_THUNK_32, chunk, re.DOTALL):
            position = match.start()
            if wide:
                target = start + position + 7 + _s32(match.group(1))
            else:
                target = int.from_bytes(match.group(1), "little") - image_base
            if target in wanted and target not in found:
                found[target] = start + position
    return found


def _old_nop_stubs(blob, header):
    ret = padded = jump = None
    for start, end in executable_spans(header, len(blob)):
        chunk = blob[start:end]
        if padded is None:
            match = re.search(rb"[\xCC\x90]\xC3", chunk)
            if match is not None:
                padded = start + match.start() + 1
        if ret is None and chunk.find(b"\xC3") >= 0:
            ret = start + chunk.find(b"\xC3")
        if jump is None and chunk.find(b"\xFF\xE0") >= 0:
            jump = start + chunk.find(b"\xFF\xE0")
    return (padded if padded is not None else ret), jump


_BYTES = bytes([0xFF, 0x15, 0x25, 0x35, 0x8B, 0x05, 0x0D, 0x3D, 0xA1, 0x48, 0x8D, 0xE9, 0xEB, 0xB8, 0xCC, 0x90,
                0xC3, 0xE0, 0x00, 0x10, 0x55])
WINDOW = 64


def _planted_image(rng: random.Random, pe32_plus: bool) -> Image:
    """Two code sections of random bytes rich in the searched opcodes, with
    references, both thunk forms, padded rets and jmp rax planted so they start
    1 to 7 bytes before every window boundary (and so straddle it)."""
    code = bytes(rng.choice(_BYTES) for _ in range(0x300))
    image = Image(pe32_plus=pe32_plus, text=0x400, extra=[SectionSpec(".code2", code, 0, SCN_CODE)])
    rdata = image.rva[".rdata"]
    for section, size in ((".text", 0x400), (".code2", 0x300)):
        start = image.rva[section]
        image.write(start, bytes(rng.choice(_BYTES) for _ in range(size)))
        for boundary in range(start + WINDOW, start + size, WINDOW):
            position = boundary - rng.randrange(1, 8)
            slot = rdata + 8 * rng.randrange(0, 0x40)
            kind = rng.randrange(6)
            if kind == 0:  # call/jmp [slot], mov reg, [slot]
                opcode = rng.choice((b"\xFF\x15", b"\xFF\x25", b"\x8B\x05", b"\x8B\x3D"))
                operand = image.base + slot if not pe32_plus else slot - (position + 6)
                raw = opcode + struct.pack("<i" if pe32_plus else "<I", operand)
            elif kind == 1:  # mov eax, [moffs32] (x86) or a reference to the end of the section
                raw = b"\xA1" + struct.pack("<I", image.base + slot) if not pe32_plus else b"\xFF\x15\x00"
            elif kind == 2:  # delay-load thunk
                if pe32_plus:
                    raw = b"\x48\x8D\x05" + struct.pack("<i", slot - (position + 7)) + rng.choice((b"\xE9", b"\xEB"))
                else:
                    raw = b"\xB8" + struct.pack("<I", image.base + slot) + rng.choice((b"\xE9", b"\xEB"))
            elif kind == 3:
                raw = rng.choice((b"\xCC\xC3", b"\x90\xC3"))
            elif kind == 4:
                raw = b"\xFF\xE0"
            else:
                raw = b"\xC3"
            image.write(position, raw[: start + size - position])
    return image


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_windowed_searches_equal_whole_section_searches(pe32_plus, monkeypatch):
    rng = random.Random(42 + pe32_plus)
    for window in (WINDOW, None):
        if window is not None:
            monkeypatch.setattr(code_refs, "SCAN_WINDOW", window)
        else:
            monkeypatch.undo()
        hits = 0
        for _ in range(30):
            image = _planted_image(rng, pe32_plus)
            blob, header = image.bytes(), _header(image)
            wanted = set(range(len(blob)))
            expected = _old_slot_references(blob, header, image.base, wanted)
            assert find_slot_references(blob, header, image.base, wanted) == expected
            thunks = _old_delay_thunks(blob, header, image.base, wanted)
            assert find_delay_thunks(blob, header, image.base, wanted) == thunks
            assert find_nop_stubs(blob, header) == _old_nop_stubs(blob, header)
            hits += len(expected) + len(thunks)
        assert hits > 100  # the planted matches are found


def test_matches_across_a_window_boundary_are_found_once(monkeypatch):
    monkeypatch.setattr(code_refs, "SCAN_WINDOW", 16)
    image = Image()
    text, rdata = image.rva[".text"], image.rva[".rdata"]
    image.write(text, bytes(0x400))
    image.write(text + 13, b"\x48\x8D\x05" + rip_disp(text + 13 + 7, rdata) + b"\xE9")  # starts 3 bytes before
    image.write(text + 31, b"\xFF\x15" + rip_disp(text + 31 + 6, rdata + 8))  # starts 1 byte before
    image.write(text + 47, b"\xCC\xC3")
    image.write(text + 63, b"\xFF\xE0")
    blob, header = image.bytes(), _header(image)
    assert find_delay_thunks(blob, header, image.base, [rdata]) == {rdata: text + 13}
    assert find_slot_references(blob, header, image.base, [rdata + 8]) == {rdata + 8: 1}
    assert find_nop_stubs(blob, header) == (text + 48, text + 63)


def test_searches_can_be_cancelled(monkeypatch):
    monkeypatch.setattr(code_refs, "SCAN_WINDOW", 64)
    image = Image()
    blob, header = image.bytes(), _header(image)
    stop = lambda: True  # noqa: E731
    with pytest.raises(Cancelled):
        find_slot_references(blob, header, image.base, [0x2000], is_cancelled=stop)
    with pytest.raises(Cancelled):
        find_delay_thunks(blob, header, image.base, [0x2000], is_cancelled=stop)
    with pytest.raises(Cancelled):
        find_nop_stubs(blob, header, is_cancelled=stop)
    assert find_nop_stubs(blob, header, is_cancelled=lambda: False) == find_nop_stubs(blob, header)
