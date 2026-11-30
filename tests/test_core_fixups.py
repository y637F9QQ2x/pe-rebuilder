"""Base relocation validation, TLS callbacks and load config state."""

from __future__ import annotations

import struct

import pytest

from _images import Image
from _pe_factory import SCN_CODE, SectionSpec
from pe_rebuilder.core import fixups
from pe_rebuilder.core.fixups import (
    COOKIE_DEFAULT_32,
    COOKIE_DEFAULT_64,
    analyze_relocations,
    load_config_patches,
    read_load_config,
    read_tls,
    tls_patches,
)
from pe_rebuilder.core.pe_parser import parse_pe_header

DIR64, HIGHLOW, HIGHADJ = 10, 3, 4


def _relocations(image: Image, blocks, *, at=None, size=None):
    """Write base relocation blocks [(page, [(type, offset), ...]), ...] into .rdata."""
    rva = image.rva[".rdata"] if at is None else at
    raw = b""
    for page, entries in blocks:
        body = b"".join(struct.pack("<H", (kind << 12) | offset) for kind, offset in entries)
        raw += struct.pack("<II", page, 8 + len(body)) + body
    image.write(rva, raw)
    image.directory(5, rva, len(raw) if size is None else size)
    return rva


def _report(image: Image):
    return analyze_relocations(image.bytes(), parse_pe_header(image.bytes()), image.base)


def test_no_relocations():
    assert not _report(Image()).present


def test_valid_relocations_that_match_the_image():
    image = Image()
    data = image.rva[".data"]
    for index in range(10):
        image.pointer(data + 8 * index, image.base + 0x1000 + index)
    _relocations(image, [(data, [(DIR64, 8 * index) for index in range(10)] + [(0, 0)])])
    report = _report(image)
    assert report.present and not report.broken and report.problems == ()
    assert (report.blocks, report.entries, report.pointer_entries, report.in_image) == (1, 10, 10, 10)
    assert report.sections == (".data",) and report.uncovered_code == (".text",)
    assert not report.stub_only and not report.mismatched


def test_relocations_that_do_not_describe_the_image_are_mismatched():
    image = Image()
    data = image.rva[".data"]
    for index in range(10):
        image.pointer(data + 8 * index, 0x12345678 + index)  # not relocated pointers
    _relocations(image, [(data, [(DIR64, 8 * index) for index in range(10)])])
    report = _report(image)
    assert report.mismatched and report.broken and not report.fatal


def test_stub_only_relocations():
    image = Image(extra=[SectionSpec(".code2", b"\x90" * 0x100, 0, SCN_CODE)])
    text = image.rva[".text"]
    image.pointer(text + 0x10, image.base + text)
    _relocations(image, [(text, [(DIR64, 0x10)])])
    report = _report(image)
    assert report.stub_only and report.sections == (".text",) and report.uncovered_code == (".code2",)


def test_x86_relocations_and_highadj():
    image = Image(pe32_plus=False)
    data = image.rva[".data"]
    image.pointer(data, image.base + 0x1000)
    _relocations(image, [(data, [(HIGHLOW, 0), (HIGHADJ, 4), (0x7, 0x123), (1, 8), (2, 12)])])
    report = _report(image)
    assert report.problems == () and report.entries == 4 and report.pointer_entries == 1


@pytest.mark.parametrize(
    "blocks, size, message, fatal",
    [
        ([(0x1000, [(DIR64, 0)])], 6, "do not form a block", True),
        ([(0x1000, [(DIR64, 0)])], 0x3000, "past the end", True),
        ([(0x7FFF0000, [(DIR64, 0)])], None, "outside the image", True),
        ([(0x1010, [(DIR64, 0)])], None, "not page-aligned", False),
        ([(0x1000, [(5, 0)])], None, "not valid for this machine", True),
        ([(0x1000, [(DIR64, 0xFFF)])], None, "", False),  # inside the image (last bytes of .text's page)
    ],
)
def test_malformed_relocations(blocks, size, message, fatal):
    image = Image()
    _relocations(image, blocks, size=size)
    report = _report(image)
    assert report.fatal is fatal
    if message:
        assert any(message in problem for problem in report.problems)


def test_block_sizes_trailing_bytes_and_targets():
    image = Image()
    rdata = image.rva[".rdata"]
    image.write(rdata, struct.pack("<II", 0x1000, 4))  # SizeOfBlock below 8
    image.directory(5, rdata, 8)
    assert "invalid size" in _report(image).problems[0] and _report(image).fatal
    image.write(rdata, struct.pack("<IIH", 0x1000, 11, 0))  # odd size
    image.directory(5, rdata, 12)
    assert _report(image).fatal
    image = Image()
    rva = _relocations(image, [(0x1000, [(DIR64, 0)])])
    image.write(rva + 10, b"\x01\x02")
    image.directory(5, rva, 12)
    assert "do not form a block" in _report(image).problems[-1]
    image = Image()
    last = parse_pe_header(image.bytes()).size_of_image - 0x1000
    _relocations(image, [(last, [(DIR64, 0xFF8)])])  # past the last section's data, inside its page
    report = _report(image)
    assert not report.fatal and "not inside a section" in report.problems[0]
    image = Image()
    _relocations(image, [(last, [(DIR64, 0xFFC)])])  # the 8-byte target runs past the image
    assert _report(image).fatal


def test_problem_list_and_entry_count_are_bounded(monkeypatch):
    image = Image()
    _relocations(image, [(0x1000, [(5, index) for index in range(20)])])
    assert len(_report(image).problems) == 8
    monkeypatch.setattr(fixups, "MAX_RELOCATION_ENTRIES", 3)
    image = Image()
    _relocations(image, [(0x1000, [(DIR64, index * 8) for index in range(5)])])
    assert any("more than 3 relocations" in problem for problem in _report(image).problems)


# ------------------------------------------------------------------------ TLS


def _tls(image: Image, callbacks, *, array_va=None):
    rdata = image.rva[".rdata"]
    size = image.pointer_size
    directory, array = rdata + 0x300, rdata + 0x340
    fields = [0, 0, image.base + image.rva[".data"], image.base + array if array_va is None else array_va, 0]
    fmt = "<QQQQII" if size == 8 else "<IIIIII"
    image.write(directory, struct.pack(fmt, *fields, 0))
    for index, value in enumerate(list(callbacks) + [0]):
        image.pointer(array + index * size, value)
    image.directory(9, directory, 40 if size == 8 else 24)
    return array


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_tls_callbacks(pe32_plus):
    image = Image(pe32_plus=pe32_plus)
    text = image.rva[".text"]
    array = _tls(image, [image.base + text + 0x10, image.base + text + 0x20, 0x7FF0_0000])
    report = read_tls(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert report.present and report.array_rva == array and report.problems == ()
    assert [(callback.rva, callback.section) for callback in report.callbacks] == [
        (text + 0x10, ".text"), (text + 0x20, ".text"), (None, ""),
    ]
    size = image.pointer_size
    patches = tls_patches(report, lambda callback: callback.rva == text + 0x20, size)
    fmt = "<Q" if size == 8 else "<I"
    assert patches == [(array, struct.pack(fmt, image.base + text + 0x20) + bytes(2 * size))]
    assert tls_patches(report, lambda callback: True, size) == []


def test_tls_edge_cases(monkeypatch):
    image = Image()
    assert not read_tls(image.bytes(), parse_pe_header(image.bytes()), image.base).present
    _tls(image, [], array_va=0)
    assert read_tls(image.bytes(), parse_pe_header(image.bytes()), image.base).callbacks == ()
    _tls(image, [], array_va=0x10)
    assert "outside the image" in read_tls(image.bytes(), parse_pe_header(image.bytes()), image.base).problems[0]
    image.directory(9, len(image.data) - 8, 40)
    assert "outside the image" in read_tls(image.bytes(), parse_pe_header(image.bytes()), image.base).problems[0]
    image = Image()
    _tls(image, [image.base + 0x1000] * 3, array_va=image.base + len(image.data) - 16)
    image.pointer(len(image.data) - 16, image.base + 0x1000)
    image.pointer(len(image.data) - 8, image.base + 0x1000)
    assert "runs past the end" in read_tls(image.bytes(), parse_pe_header(image.bytes()), image.base).problems[0]
    monkeypatch.setattr(fixups, "MAX_TLS_CALLBACKS", 2)
    image = Image()
    _tls(image, [image.base + 0x1000] * 3)
    report = read_tls(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert len(report.callbacks) == 2 and "more than 2" in report.problems[0]


# ---------------------------------------------------------------- load config


def _load_config(image: Image, *, cookie=None, check=None, dispatch=None, flags=0x100, size=None, cookie_va=None):
    rdata, data = image.rva[".rdata"], image.rva[".data"]
    wide = image.pointer_size == 8
    config = rdata + 0x400
    struct_size = (0x94 if wide else 0x5C) if size is None else size
    image.write(config, struct.pack("<I", struct_size) + bytes(0x140))
    cookie_rva = data + 0x40
    pointer = "<Q" if wide else "<I"
    struct.pack_into(pointer, image.data, config + (0x58 if wide else 0x3C), image.base + cookie_rva if cookie_va is None else cookie_va)
    if cookie is not None:
        image.pointer(cookie_rva, cookie)
    check_rva, dispatch_rva = rdata + 0x600, rdata + 0x608
    if check is not None:
        struct.pack_into(pointer, image.data, config + (0x70 if wide else 0x48), image.base + check_rva)
        image.pointer(check_rva, check)
    if dispatch is not None:
        struct.pack_into(pointer, image.data, config + (0x78 if wide else 0x4C), image.base + dispatch_rva)
        image.pointer(dispatch_rva, dispatch)
    struct.pack_into("<I", image.data, config + (0x90 if wide else 0x58), flags)
    image.directory(10, config, struct_size)
    return cookie_rva, check_rva, dispatch_rva


def test_load_config_cookie_and_cfg():
    image = Image(rdata=0x800)
    cookie_rva, check_rva, dispatch_rva = _load_config(
        image, cookie=0x1234_5678_9ABC, check=0x7FFB_0000_1000, dispatch=image.base + 0x1000
    )
    report = read_load_config(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert report.present and report.cookie_rva == cookie_rva and report.cookie_changed
    assert report.cookie_default == COOKIE_DEFAULT_64 and report.guard_flags == 0x100 and report.cfg_instrumented
    assert [(slot.label, slot.kind, slot.slot_rva, slot.in_image) for slot in report.cfg_slots] == [
        ("GuardCFCheckFunctionPointer", "check", check_rva, False),
        ("GuardCFDispatchFunctionPointer", "dispatch", dispatch_rva, True),
    ]
    assert [slot.label for slot in report.runtime_cfg_slots] == ["GuardCFCheckFunctionPointer"]
    patches, restored, missing = load_config_patches(report, 8, image.base, reset_cookie=True, stubs=(0x1100, 0x1200))
    assert patches == [
        (cookie_rva, struct.pack("<Q", COOKIE_DEFAULT_64)),
        (check_rva, struct.pack("<Q", image.base + 0x1100)),
    ]
    assert restored == ["GuardCFCheckFunctionPointer"] and missing == []
    patches, restored, missing = load_config_patches(report, 8, image.base, reset_cookie=False, stubs=(None, None))
    assert patches == [] and missing == ["GuardCFCheckFunctionPointer"]
    assert load_config_patches(report, 8, image.base, reset_cookie=False) == ([], [], [])


def test_load_config_x86_and_dispatch_stub():
    image = Image(pe32_plus=False, rdata=0x800)
    cookie_rva, _, dispatch_rva = _load_config(image, cookie=COOKIE_DEFAULT_32, dispatch=0x77001000)
    report = read_load_config(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert not report.cookie_changed and report.cookie_default == COOKIE_DEFAULT_32
    patches, restored, _ = load_config_patches(report, 4, image.base, reset_cookie=True, stubs=(0x1100, 0x1200))
    assert patches == [(dispatch_rva, struct.pack("<I", image.base + 0x1200))] and restored == [
        "GuardCFDispatchFunctionPointer"
    ]


def test_load_config_edge_cases():
    image = Image(rdata=0x800)
    assert not read_load_config(image.bytes(), parse_pe_header(image.bytes()), image.base).present
    _load_config(image, size=0x40)  # too small for the cookie and the CFG fields
    report = read_load_config(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert report.cookie_value is None and report.guard_flags is None and report.cfg_slots == ()
    image = Image(rdata=0x800)
    _load_config(image, cookie_va=0x10, check=0)
    report = read_load_config(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert "security cookie" in report.problems[0]
    image = Image(rdata=0x800)
    _, check_rva, _ = _load_config(image, check=1)
    struct.pack_into("<Q", image.data, image.rva[".rdata"] + 0x400 + 0x70, 0x20)  # the pointer variable is outside
    report = read_load_config(image.bytes(), parse_pe_header(image.bytes()), image.base)
    assert "GuardCFCheckFunctionPointer points to 0x20" in report.problems[0]
    image.directory(10, len(image.data) - 2, 0x94)
    assert "outside the image" in read_load_config(image.bytes(), parse_pe_header(image.bytes()), image.base).problems[0]
