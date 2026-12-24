from __future__ import annotations

import json

import pytest

from pe_rebuilder.core import module_map
from pe_rebuilder.core.errors import ParseError
from pe_rebuilder.core.module_map import FORMAT, ModuleSpec, dump_module_map, parse_module_map


def _document(modules, **extra) -> str:
    return json.dumps({"format": FORMAT, "version": 1, "modules": modules, **extra})


def test_parse_paths_and_inline_exports():
    text = _document(
        [
            {"name": "KERNEL32.DLL", "base": "0x7ffb2a3c0000", "path": "C:\\Windows\\System32\\kernel32.dll"},
            {"name": "helper.dll", "base": 268435456, "exports": {"0x10001000": "Init", "268439568": "#7"}},
        ]
    )
    specs = parse_module_map(text)
    assert specs == [
        ModuleSpec("KERNEL32.DLL", 0x7FFB2A3C0000, path="C:\\Windows\\System32\\kernel32.dll"),
        ModuleSpec("helper.dll", 0x10000000, exports={0x10001000: "Init", 0x10001010: "#7"}),
    ]
    assert parse_module_map(text.encode("utf-8")) == specs
    assert parse_module_map(b"\xef\xbb\xbf" + text.encode("utf-8")) == specs
    assert parse_module_map("\ufeff" + text) == specs
    assert parse_module_map(_document([])) == []


def test_round_trip():
    specs = [
        ModuleSpec("a.dll", 0x10000, path="relative/a.dll"),
        ModuleSpec("\u540d\u524d.dll", (1 << 64) - 0x10000, exports={5: "#5", 1: "First", (1 << 64) - 1: "Last"}),
        ModuleSpec("empty.dll", 0, exports={}),
    ]
    text = dump_module_map(specs)
    assert parse_module_map(text) == specs
    assert dump_module_map(parse_module_map(text)) == text
    assert text.endswith("\n")
    with pytest.raises(ParseError):
        dump_module_map(["not a spec"])  # type: ignore[list-item]
    with pytest.raises(ParseError):
        dump_module_map([ModuleSpec("bad/name.dll", 0, path="x")])


@pytest.mark.parametrize(
    "document, message",
    [
        ("[]", "JSON object"),
        ("{", "not valid JSON"),
        ('{"format": "x", "version": 1, "modules": []}', "format"),
        (json.dumps({"format": FORMAT, "version": 4, "modules": []}), "version"),
        (json.dumps({"format": FORMAT, "version": True, "modules": []}), "version"),
        (json.dumps({"format": FORMAT, "version": 1, "modules": {}}), "modules must be a list"),
        (_document([], extra=1), "unknown top-level"),
        ('{"format": "%s", "format": "%s", "version": 1, "modules": []}' % (FORMAT, FORMAT), "duplicate key"),
        (_document([5]), "expected an object"),
        (_document([{"name": "a.dll", "base": 1, "path": "x", "size": 3}]), "unknown key"),
        (_document([{"base": 1, "path": "x"}]), "non-empty string"),
        (_document([{"name": "", "base": 1, "path": "x"}]), "non-empty string"),
        (_document([{"name": "x" * 256, "base": 1, "path": "x"}]), "longer than 255"),
        (_document([{"name": "d\\a.dll", "base": 1, "path": "x"}]), "without a path"),
        (_document([{"name": "a.dll", "path": "x"}]), "missing base"),
        (_document([{"name": "a.dll", "base": True, "path": "x"}]), "boolean"),
        (_document([{"name": "a.dll", "base": -1, "path": "x"}]), "64 bits"),
        (_document([{"name": "a.dll", "base": 1 << 64, "path": "x"}]), "64 bits"),
        (_document([{"name": "a.dll", "base": "0x", "path": "x"}]), "not an address"),
        (_document([{"name": "a.dll", "base": "12z", "path": "x"}]), "not an address"),
        (_document([{"name": "a.dll", "base": "0xfffffffffffffffff", "path": "x"}]), "64 bits"),
        (_document([{"name": "a.dll", "base": "\u0661", "path": "x"}]), "not an address"),
        (_document([{"name": "a.dll", "base": 1.5, "path": "x"}]), "expected an address"),
        (_document([{"name": "a.dll", "base": "1" * 41, "path": "x"}]), "not an address"),
        (_document([{"name": "a.dll", "base": 1}]), "exactly one"),
        (_document([{"name": "a.dll", "base": 1, "path": "x", "exports": {}}]), "exactly one"),
        (_document([{"name": "a.dll", "base": 1, "path": ""}]), "non-empty string"),
        (_document([{"name": "a.dll", "base": 1, "path": "a\x00b"}]), "NUL"),
        (_document([{"name": "a.dll", "base": 1, "exports": []}]), "expected an object"),
        (_document([{"name": "a.dll", "base": 1, "exports": {"0x10": "a", "16": "b"}}]), "listed twice"),
        (_document([{"name": "a.dll", "base": 1, "exports": {"0x10": ""}}]), "non-empty string"),
        (_document([{"name": "a.dll", "base": 1, "exports": {"0x10": 5}}]), "non-empty string"),
        (_document([{"name": "a.dll", "base": 1, "exports": {"zz": "f"}}]), "not an address"),
        ('{"format": NaN}', "NaN"),
        ('{"format": Infinity}', "Infinity"),
        ('{"n": ' + "9" * 50 + "}", "too long"),
        ('{"n": 1.' + "5" * 50 + "}", "too long"),
        ("[" * 40 + "]" * 40, "nests deeper"),
        (b"\xff\xfe", "not UTF-8"),
        (5, "expected str or bytes"),
    ],
)
def test_invalid_documents(document, message):
    with pytest.raises(ParseError, match=message):
        parse_module_map(document)


def test_depth_check_ignores_brackets_in_strings():
    text = _document([{"name": "a.dll", "base": 1, "path": "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\\\"{{{{"}])
    assert parse_module_map(text)[0].path.startswith("[[[")


def test_size_and_count_limits(monkeypatch):
    monkeypatch.setattr(module_map, "MAX_MODULE_MAP_SIZE", 100)
    with pytest.raises(ParseError, match="larger"):
        parse_module_map(b" " * 101)
    with pytest.raises(ParseError, match="larger"):
        parse_module_map(" " * 101)
    monkeypatch.setattr(module_map, "MAX_MODULE_MAP_SIZE", 1 << 24)
    monkeypatch.setattr(module_map, "MAX_MODULES", 2)
    with pytest.raises(ParseError, match="more than 2 modules"):
        parse_module_map(_document([{"name": f"{index}.dll", "base": 1, "path": "x"} for index in range(3)]))
    monkeypatch.setattr(module_map, "MAX_EXPORTS", 1)
    with pytest.raises(ParseError, match="more than 1 entries"):
        parse_module_map(_document([{"name": "a.dll", "base": 1, "exports": {"1": "a", "2": "b"}}]))


def test_deep_nesting_never_raises_recursion_error():
    with pytest.raises(ParseError):
        parse_module_map("[" * 100000)


def _document_v2(modules) -> str:
    return json.dumps({"format": FORMAT, "version": 2, "modules": modules})


def test_version_2_documents():
    specs = parse_module_map(
        _document_v2(
            [
                {
                    "name": "KERNEL32.dll", "base": "0x7ffa00000000", "size": "0xc2000", "path": "C:\\k32.dll",
                    "exports": {"0x7ffa00001000": "CreateFileW"}, "forwarded": {"0x7ffb00001000": "HeapAlloc"},
                },
                {"name": "only_path.dll", "base": 1, "path": "x.dll"},
                {"name": "in_memory.dll", "base": "0x10000", "exports": {}},
            ]
        )
    )
    assert specs[0] == ModuleSpec(
        "KERNEL32.dll", 0x7FFA00000000, path="C:\\k32.dll", exports={0x7FFA00001000: "CreateFileW"},
        size=0xC2000, forwarded={0x7FFB00001000: "HeapAlloc"},
    )
    assert specs[0].needs_version_2 and not specs[1].needs_version_2 and not specs[2].needs_version_2
    text = dump_module_map(specs)
    assert json.loads(text)["version"] == 2 and parse_module_map(text) == specs
    assert json.loads(dump_module_map(specs[1:]))["version"] == 1  # a format-version-1 document


@pytest.mark.parametrize(
    "module, message",
    [
        ({"name": "a.dll", "base": 1}, "a path or exports"),
        ({"name": "a.dll", "base": 1, "path": "x", "forwarded": {}}, "forwarded requires exports"),
        ({"name": "a.dll", "base": 1, "exports": {}, "forwarded": []}, "expected an object"),
        ({"name": "a.dll", "base": 1, "exports": {}, "size": "0x40000000"}, "exceeds"),
        ({"name": "a.dll", "base": 1, "exports": {}, "size": -1}, "64 bits"),
        ({"name": "a.dll", "base": 1, "exports": {}, "other": 1}, "unknown key"),
    ],
)
def test_invalid_version_2_modules(module, message):
    with pytest.raises(ParseError, match=message):
        parse_module_map(_document_v2([module]))


def _document_v3(modules) -> str:
    return json.dumps({"format": FORMAT, "version": 3, "modules": modules})


def test_version_3_hints_and_aliases_round_trip():
    spec = ModuleSpec(
        "KERNEL32.dll", 0x7FFA00000000, path="C:\\k32.dll",
        exports={0x7FFA00001000: "CreateFileW", 0x7FFA00001010: "CloseHandle"},
        size=0x10000,
        forwarded={0x7FFB00001000: "HeapAlloc"},
        hints={"CloseHandle": 0, "CreateFileW": 1, "HeapAlloc": 3},
        aliases={0x7FFA00001000: ("#2", "CreateFileAlias"), 0x7FFB00001000: ("#4",)},
    )
    assert spec.version == 3 and spec.needs_version_2
    assert spec.names(0x7FFA00001000) == ("CreateFileW", "#2", "CreateFileAlias")
    assert spec.names(0x7FFB00001000) == ("HeapAlloc", "#4") and spec.names(0x7FFA00001010) == ("CloseHandle",)
    assert spec.names(0x1234) == ()
    text = dump_module_map([spec])
    document = json.loads(text)
    assert document["version"] == 3
    item = document["modules"][0]
    assert item["exports"]["0x7ffa00001000"] == ["CreateFileW", "#2", "CreateFileAlias"]
    assert item["exports"]["0x7ffa00001010"] == "CloseHandle"  # one name stays a string
    assert item["forwarded"] == {"0x7ffb00001000": ["HeapAlloc", "#4"]}
    assert item["hints"] == {"CloseHandle": 0, "CreateFileW": 1, "HeapAlloc": 3}
    assert parse_module_map(text) == [spec]
    # Without hints and aliases the lower versions are still written.
    plain = ModuleSpec("a.dll", 1, exports={2: "F"}, hints={}, aliases={2: ()})
    assert plain.version == 1 and json.loads(dump_module_map([plain]))["version"] == 1


def test_version_3_merges_aliases_of_both_tables():
    (spec,) = parse_module_map(
        _document_v3([{"name": "a.dll", "base": 1, "exports": {"0x10": ["F", "#1"]}, "forwarded": {"0x10": ["G", "#1", "H"]}}])
    )
    assert spec.exports == {0x10: "F"} and spec.forwarded == {0x10: "G"}
    assert spec.aliases == {0x10: ("#1", "H")}
    assert spec.names(0x10) == ("F", "G", "#1", "H")


@pytest.mark.parametrize(
    "module, message",
    [
        ({"name": "a.dll", "base": 1, "exports": {"0x10": []}}, "list of names is empty"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": ["F", "F"]}}, "listed twice"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": ["F", 5]}}, "non-empty string"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": "F"}, "hints": []}, "expected an object"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": "F"}, "hints": {"F": -1}}, "a hint is an integer"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": "F"}, "hints": {"F": 0x10000}}, "a hint is an integer"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": "F"}, "hints": {"F": True}}, "a hint is an integer"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": "F"}, "hints": {"F": "1"}}, "a hint is an integer"),
        ({"name": "a.dll", "base": 1, "exports": {"0x10": "F"}, "hints": {"": 1}}, "non-empty string"),
        ({"name": "a.dll", "base": 1, "path": "x", "hints": {}}, "hints require exports"),
        ({"name": "a.dll", "base": 1, "exports": {}, "other": 1}, "unknown key"),
    ],
)
def test_invalid_version_3_modules(module, message):
    with pytest.raises(ParseError, match=message):
        parse_module_map(_document_v3([module]))


def test_version_3_limits(monkeypatch):
    monkeypatch.setattr(module_map, "MAX_ALIASES", 2)
    with pytest.raises(ParseError, match="more than 2 names"):
        parse_module_map(_document_v3([{"name": "a.dll", "base": 1, "exports": {"0x10": ["A", "B", "C"]}}]))
    assert parse_module_map(_document_v3([{"name": "a.dll", "base": 1, "exports": {"0x10": ["A", "B"]}}]))
    monkeypatch.setattr(module_map, "MAX_EXPORTS", 1)
    with pytest.raises(ParseError, match="more than 1 entries"):
        parse_module_map(_document_v3([{"name": "a.dll", "base": 1, "exports": {}, "hints": {"A": 1, "B": 2}}]))


def test_lists_and_hints_need_version_3():
    with pytest.raises(ParseError, match="non-empty string"):
        parse_module_map(_document_v2([{"name": "a.dll", "base": 1, "exports": {"0x10": ["F", "#1"]}}]))
    with pytest.raises(ParseError, match="unknown key"):
        parse_module_map(_document_v2([{"name": "a.dll", "base": 1, "exports": {}, "hints": {}}]))
