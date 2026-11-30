"""Byte-pattern searches in executable sections."""

from __future__ import annotations

import struct

from _images import Image, rip_disp
from pe_rebuilder.core.code_refs import executable_spans, find_delay_thunks, find_nop_stubs, find_slot_references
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
