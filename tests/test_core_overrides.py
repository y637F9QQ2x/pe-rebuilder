"""Import override files, strict JSON and overlays."""

from __future__ import annotations

import json
import struct

import pytest

from _pe_factory import SCN_CODE, SectionSpec, build_pe
from pe_rebuilder.core.checksum import pe_checksum
from pe_rebuilder.core.errors import BuildError, ParseError
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.overlay import Overlay, append_overlay, find_overlay
from pe_rebuilder.core.overrides import (
    FORMAT,
    MODE_MERGE,
    MODE_REPLACE,
    ImportOverrides,
    dump_import_overrides,
    parse_import_overrides,
)
from pe_rebuilder.core.pe_parser import parse_pe_header
from pe_rebuilder.core.strict_json import load_strict_json, parse_address, parse_text


def _document(**fields) -> str:
    return json.dumps({"format": FORMAT, "version": 1, **fields})


def test_parse_overrides():
    overrides = parse_import_overrides(
        _document(
            mode="replace",
            slots={"0x3010": "KERNEL32.dll!CreateFileW", "12312": "ws2_32.dll!#23", "0x3020": " DROP "},
            unresolved={"0x3028": "0x7ff6a0001234"},
        )
    )
    assert overrides.mode == MODE_REPLACE
    assert overrides.imports == {0x3010: ("KERNEL32.dll", "CreateFileW"), 12312: ("ws2_32.dll", "#23")}
    assert overrides.dropped == [0x3020]
    assert parse_import_overrides(_document()).slots == {} and parse_import_overrides(_document()).mode == MODE_MERGE
    # The function is what follows the last "!" (DLL names may contain "!").
    assert parse_import_overrides(_document(slots={"0x10": "a!b.dll!y"})).imports == {0x10: ("a!b.dll", "y")}


@pytest.mark.parametrize(
    "document, message",
    [
        ("[]", "JSON object"),
        (_document(extra=1), "unknown top-level"),
        (json.dumps({"format": "x", "version": 1}), "format"),
        (json.dumps({"format": FORMAT, "version": 3}), "version"),
        (json.dumps({"format": FORMAT, "version": True}), "version"),
        (_document(mode="sometimes"), "mode"),
        (_document(slots=[]), "slots must be an object"),
        (_document(unresolved=[]), "unresolved must be an object"),
        (_document(slots={"0x10": "nomodule"}), "neither"),
        (_document(slots={"0x10": "!f"}), "neither"),
        (_document(slots={"0x10": "a.dll!"}), "neither"),
        (_document(slots={"0x10": "dir/a.dll!f"}), "without a path"),
        (_document(slots={"0x10": "a.dll!#99999"}), "ordinal"),
        (_document(slots={"0x10": ""}), "non-empty string"),
        (_document(slots={"0x10": 5}), "non-empty string"),
        (_document(slots={"0x100000000": "a.dll!f"}), "32 bits"),
        (_document(slots={"zz": "a.dll!f"}), "not an address"),
        ('{"format": "%s", "version": 1, "slots": {"0x10": "a.dll!f", "16": "a.dll!g"}}' % FORMAT, "listed twice"),
    ],
)
def test_invalid_override_files(document, message):
    with pytest.raises(ParseError, match=message):
        parse_import_overrides(document)


def test_override_limits(monkeypatch):
    from pe_rebuilder.core import overrides

    monkeypatch.setattr(overrides, "MAX_IMPORT_ENTRIES", 1)
    with pytest.raises(ParseError, match="more than 1 slots"):
        parse_import_overrides(_document(slots={"1": "a.dll!f", "2": "a.dll!g"}))


def test_dump_round_trip():
    entries = [IATEntry(0x3008, "USER32.dll", "MessageBoxW"), IATEntry(0x3000, "KERNEL32.dll", "#17")]
    text = dump_import_overrides(entries, unresolved=[(0x3010, 0xDEAD)], mode=MODE_REPLACE)
    document = json.loads(text)
    assert list(document["slots"]) == ["0x3000", "0x3008"]
    assert document["unresolved"] == {"0x3010": "0xdead"}
    parsed = parse_import_overrides(text)
    assert parsed == ImportOverrides(MODE_REPLACE, {0x3000: ("KERNEL32.dll", "#17"), 0x3008: ("USER32.dll", "MessageBoxW")})
    with pytest.raises(ParseError):
        dump_import_overrides(entries, mode="other")
    with pytest.raises(ParseError):
        dump_import_overrides([IATEntry(0x10, "bad/name.dll", "f")])


def test_strict_json_helpers():
    assert load_strict_json(b"\xef\xbb\xbf{}", "the thing", 10) == {}
    with pytest.raises(ParseError, match="the thing is larger"):
        load_strict_json(b"{}" * 10, "the thing", 4)
    with pytest.raises(ParseError, match="duplicate key 'a' in the thing"):
        load_strict_json('{"a": 1, "a": 2}', "the thing", 100)
    with pytest.raises(ParseError, match="NaN is not allowed in the thing"):
        load_strict_json('{"a": NaN}', "the thing", 100)
    assert parse_address(" 0x10 ", "x") == 16 and parse_address("255", "x", bits=8) == 255
    with pytest.raises(ParseError, match="8 bits"):
        parse_address(256, "x", bits=8)
    assert parse_text("ok", "x", 2) == "ok"
    with pytest.raises(ParseError, match="NUL"):
        parse_text("a\x00", "x", 5)


def _pe_with_overlay(overlay: bytes = b"", certificate: bytes = b"") -> bytes:
    built = build_pe(sections=[SectionSpec(".text", b"\xC3" * 0x10, 0, SCN_CODE)], with_reloc=False)
    data = bytearray(built.data) + overlay
    if certificate:
        offset = len(data)
        data += certificate
        header = parse_pe_header(bytes(data))
        directories = header.optional_header_offset + 112
        struct.pack_into("<II", data, directories + 4 * 8, offset, len(certificate))
    return bytes(data)


def test_find_overlay():
    assert find_overlay(_pe_with_overlay()) == Overlay(b"", len(_pe_with_overlay()), 0)
    plain = _pe_with_overlay(b"PAYLOAD")
    overlay = find_overlay(plain)
    assert overlay.data == b"PAYLOAD" and overlay.offset == len(plain) - 7 and overlay.certificate_size == 0
    signed = _pe_with_overlay(b"PAYLOAD", b"C" * 16)
    assert find_overlay(signed) == Overlay(b"PAYLOAD", len(plain) - 7, 16)
    only_certificate = _pe_with_overlay(b"", b"C" * 8)
    assert find_overlay(only_certificate).data == b""
    truncated = _pe_with_overlay(b"P", b"C" * 8)[:-4]  # the certificate runs past the end
    assert find_overlay(truncated).data == b"P"


def test_append_overlay(monkeypatch):
    pe = _pe_with_overlay()
    combined = append_overlay(pe, b"PAYLOAD!")
    header = parse_pe_header(combined)
    field = header.checksum_offset
    assert len(combined) == len(pe) + 8 and combined.endswith(b"PAYLOAD!")
    assert combined[:field] == pe[:field] and combined[field + 4 : len(pe)] == pe[field + 4 :]
    assert header.checksum == pe_checksum(combined) != parse_pe_header(pe).checksum
    assert append_overlay(pe, b"") == pe
    assert append_overlay(b"not a pe", b"x") == b"not a pex"  # no headers: nothing to update
    from pe_rebuilder.core import overlay as overlay_module

    monkeypatch.setattr(overlay_module, "MAX_IMAGE_SIZE", len(pe))
    with pytest.raises(BuildError, match="exceed"):
        append_overlay(pe, b"x")


def test_overrides_for_another_module():
    text = dump_import_overrides([IATEntry(0x3000, "KERNEL32.dll", "CreateFileW")], module="unpacked.dll")
    document = json.loads(text)
    assert document["version"] == 2 and document["module"] == "unpacked.dll"
    parsed = parse_import_overrides(text)
    assert parsed.module == "unpacked.dll" and parsed.imports == {0x3000: ("KERNEL32.dll", "CreateFileW")}
    assert parse_import_overrides(dump_import_overrides([])).module == ""
    assert json.loads(dump_import_overrides([]))["version"] == 1  # still readable by version 1.0
    assert parse_import_overrides(json.dumps({"format": FORMAT, "version": 2, "slots": {}})).module == ""
    assert parse_import_overrides(json.dumps({"format": FORMAT, "version": 2, "module": " image_7ff0000 "})).module == (
        "image_7ff0000"
    )


@pytest.mark.parametrize(
    "fields, message",
    [
        ({"version": 1, "module": "a.dll"}, "unknown top-level"),
        ({"version": 2, "module": ""}, "non-empty string"),
        ({"version": 2, "module": "   "}, "must be a file name"),
        ({"version": 2, "module": "C:\\x\\a.dll"}, "must be a file name"),
        ({"version": 2, "module": "dir/a.dll"}, "must be a file name"),
        ({"version": 2, "module": 5}, "non-empty string"),
        ({"version": 2, "module": "a" * 256}, "longer than 255"),
        ({"version": 2, "other": 1}, "unknown top-level"),
    ],
)
def test_invalid_module_fields(fields, message):
    with pytest.raises(ParseError, match=message):
        parse_import_overrides(json.dumps({"format": FORMAT, **fields}))
