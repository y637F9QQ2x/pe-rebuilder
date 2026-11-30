"""The import and delay-load directories of a memory image."""

from __future__ import annotations

import struct

import pytest

from _images import Image, add_delay_import, hint_name
from _scenario import make_process
from pe_rebuilder.core.directories import read_delay_directory, read_import_directory, slot_value
from pe_rebuilder.core.pe_parser import parse_pe_header


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_intact_import_directory(pe32_plus):
    process = make_process(pe32_plus=pe32_plus, wipe_imports=False)
    header = parse_pe_header(process.image)
    found = read_import_directory(process.image, header)
    assert found.present and found.problems == () and found.without_lookup == ()
    assert {entry.rva: (entry.module, entry.name) for entry in found.entries} == process.expected
    for entry in found.entries:
        assert entry.source == "directory"
        assert entry.address == process.addresses[(entry.module, entry.name)]  # the slot's current value
    assert all(descriptor.timestamp == 0 for descriptor in found.descriptors)
    names = [entry.name for entry in found.descriptors[0].entries]
    assert [entry.hint for entry in found.descriptors[0].entries] == [0] * len(names)


def test_missing_directory():
    process = make_process()
    assert not read_import_directory(process.image, parse_pe_header(process.image)).present


def _directory_image():
    """An image with two hand-made import descriptors in .rdata and their IAT in .data."""
    image = Image()
    rdata, data = image.rva[".rdata"], image.rva[".data"]
    ilt_a, ilt_b = rdata + 0x100, rdata + 0x140
    strings = rdata + 0x200
    position = strings
    image.write(position, b"a.dll\x00")
    name_a = position
    position += 8
    image.write(position, b"b.dll\x00")
    name_b = position
    position += 8
    first = position
    position = hint_name(image, position, "Alpha", hint=7)
    image.pointer(ilt_a, first)
    image.pointer(ilt_a + 8, (1 << 63) | 12)
    image.pointer(ilt_a + 16, 0)
    second = position
    hint_name(image, position, "Beta", hint=3)
    image.pointer(ilt_b, second)
    image.pointer(ilt_b + 8, 0)
    image.write(rdata, struct.pack("<IIIII", ilt_a, 0x12345678, 0xFFFFFFFF, name_a, data))
    image.write(rdata + 20, struct.pack("<IIIII", ilt_b, 0, 0, name_b, data + 0x20))
    image.write(rdata + 40, bytes(20))
    image.directory(1, rdata, 60)
    image.pointer(data, 0x7FFA00001000)
    return image


def test_hand_made_directory_with_hints_ordinals_and_binding_fields():
    image = _directory_image()
    data = image.rva[".data"]
    found = read_import_directory(image.bytes(), parse_pe_header(image.bytes()))
    assert [(entry.rva, entry.module, entry.name, entry.hint) for entry in found.entries] == [
        (data, "a.dll", "Alpha", 7),
        (data + 8, "a.dll", "#12", 0),
        (data + 0x20, "b.dll", "Beta", 3),
    ]
    first = found.descriptors[0]
    assert (first.timestamp, first.forwarder_chain, first.first_thunk) == (
        0x12345678, 0xFFFFFFFF, data,
    )
    assert found.entries[0].address == 0x7FFA00001000 and found.entries[1].address == 0


def _damage(image: Image, index: int, **fields) -> None:
    rdata = image.rva[".rdata"]
    offset = rdata + 20 * index
    lookup, stamp, chain, name, first = struct.unpack_from("<IIIII", image.data, offset)
    values = {"lookup": lookup, "name": name, "first": first, **fields}
    struct.pack_into("<IIIII", image.data, offset, values["lookup"], stamp, chain, values["name"], values["first"])


@pytest.mark.parametrize(
    "fields, problem",
    [
        ({"name": 0x7FFF0000}, "DLL name cannot be read"),
        ({"first": 0x7FFF0000}, "not a slot in a section"),
        ({"first": 0x10}, "not a slot in a section"),  # in the headers
        ({"lookup": 0x7FFF0000}, "not mapped"),
    ],
)
def test_one_damaged_descriptor_does_not_hide_the_others(fields, problem):
    image = _directory_image()
    _damage(image, 0, **fields)
    found = read_import_directory(image.bytes(), parse_pe_header(image.bytes()))
    assert [entry.name for entry in found.entries] == ["Beta"]
    assert len(found.problems) == 1 and problem in found.problems[0]


def test_bad_lookup_entries_and_names():
    image = _directory_image()
    rdata = image.rva[".rdata"]
    image.pointer(rdata + 0x140, 0x7FFFFFF0)  # hint/name outside the image
    found = read_import_directory(image.bytes(), parse_pe_header(image.bytes()))
    assert [entry.module for entry in found.entries] == ["a.dll", "a.dll"] and "not mapped" in found.problems[0]
    image = _directory_image()
    image.pointer(rdata + 0x140, 0x80000000_00000000 >> 32)  # 0x80000000: not an ordinal in PE32+, out of range
    assert read_import_directory(image.bytes(), parse_pe_header(image.bytes())).problems
    image = _directory_image()
    image.write(rdata + 0x200, b"bad/x.dll\x00")
    found = read_import_directory(image.bytes(), parse_pe_header(image.bytes()))
    assert "without a path" in found.problems[0]
    image = _directory_image()
    image.write(rdata + 0x210 + 2, b"\x00")  # empty function name
    found = read_import_directory(image.bytes(), parse_pe_header(image.bytes()))
    assert "empty import name" in found.problems[0]


def test_descriptors_without_lookup_tables_and_limits():
    image = _directory_image()
    _damage(image, 1, lookup=0)
    found = read_import_directory(image.bytes(), parse_pe_header(image.bytes()))
    assert found.without_lookup == ((image.rva[".rdata"] + 20, "b.dll", image.rva[".data"] + 0x20),)
    assert read_import_directory(image.bytes(), parse_pe_header(image.bytes()), max_descriptors=1).problems[0].startswith(
        "the import directory has more than 1"
    )
    limited = read_import_directory(image.bytes(), parse_pe_header(image.bytes()), max_entries=1)
    assert "more than 1 imported functions" in limited.problems[0]
    image.directory(1, len(image.data) - 4, 20)  # the descriptor array runs off the image
    assert "cannot be read" in read_import_directory(image.bytes(), parse_pe_header(image.bytes())).problems[0]


def _delay_image(*, rva_based=True, pe32_plus=True):
    image = Image(pe32_plus=pe32_plus)
    rdata, data = image.rva[".rdata"], image.rva[".data"]
    slots = add_delay_import(
        image,
        descriptor=rdata,
        dll="WINHTTP.dll",
        functions=["WinHttpOpen", "#5", "WinHttpClose"],
        iat=data,
        names_table=rdata + 0x100,
        strings=rdata + 0x200,
        module_handle=data + 0x80,
        unload_iat=rdata + 0x180,
        rva_based=rva_based,
    )
    return image, slots


@pytest.mark.parametrize("rva_based, pe32_plus", [(True, True), (True, False), (False, False)])
def test_delay_descriptors(rva_based, pe32_plus):
    image, slots = _delay_image(rva_based=rva_based, pe32_plus=pe32_plus)
    descriptors, problems = read_delay_directory(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert problems == ()
    (descriptor,) = descriptors
    assert descriptor.module == "WINHTTP.dll" and descriptor.rva_based is rva_based
    assert descriptor.names == ("WinHttpOpen", "#5", "WinHttpClose") and descriptor.hints == (0, 0, 2)
    assert descriptor.slots == slots and descriptor.end_rva == slots[-1] + image.pointer_size
    assert descriptor.module_handle_rva == image.rva[".data"] + 0x80
    assert descriptor.unload_iat_rva == image.rva[".rdata"] + 0x180
    entries = descriptor.entries()
    assert [(entry.rva, entry.module, entry.name, entry.source) for entry in entries][1] == (
        slots[1], "WINHTTP.dll", "#5", "delay",
    )


def test_delay_problems():
    image, _ = _delay_image()
    rdata = image.rva[".rdata"]
    header = parse_pe_header(image.bytes())
    assert read_delay_directory(image.bytes(), header, image.base, max_descriptors=0)[1][0].startswith(
        "the delay-load directory has more than 0"
    )
    assert "more than 1 delay-loaded" in read_delay_directory(image.bytes(), header, image.base, max_entries=1)[1][0]
    struct.pack_into("<I", image.data, rdata + 12, 0x7FFF0000)  # IAT outside the image
    descriptors, problems = read_delay_directory(image.bytes(), header, image.base)
    assert descriptors == () and "not inside the image" in problems[0]
    image, _ = _delay_image()
    struct.pack_into("<I", image.data, rdata + 24, 0x7FFF0000)  # unload IAT outside: ignored
    struct.pack_into("<I", image.data, rdata + 8, 0x7FFF0000)  # module handle outside: ignored
    (descriptor,), _ = read_delay_directory(image.bytes(), header, image.base)
    assert descriptor.unload_iat_rva == 0 and descriptor.module_handle_rva == 0
    image.directory(13, len(image.data) - 8, 32)
    assert "cannot be read" in read_delay_directory(image.bytes(), parse_pe_header(image.bytes()), image.base)[1][0]
    image, _ = _delay_image()
    image.pointer(rdata + 0x100, 0x7FFFFFF0)  # a name outside the image
    assert "not mapped" in read_delay_directory(image.bytes(), header, image.base)[1][0]
    image, slots = _delay_image()
    big = Image()
    assert read_delay_directory(big.bytes(), parse_pe_header(big.bytes()), big.base) == ((), ())


def test_pe32_plus_descriptors_are_always_rva_based():
    image, slots = _delay_image()
    struct.pack_into("<I", image.data, image.rva[".rdata"], 0)  # attributes 0 ("VA-based") in a PE32+ image
    (descriptor,), problems = read_delay_directory(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert problems == () and descriptor.rva_based and descriptor.slots == slots


def test_slot_value():
    assert slot_value(b"\x01\x00\x00\x00", 0, 4) == 1
    assert slot_value(b"\x01\x00", 0, 4) is None
    assert slot_value(b"\x01\x00", -1, 1) is None
