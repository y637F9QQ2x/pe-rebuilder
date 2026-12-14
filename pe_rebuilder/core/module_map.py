"""Module maps: which modules a process had loaded, where, and what they export.

Without a live debugger the rebuilder needs this information from somewhere
else.  A module map is a UTF-8 JSON document::

    {
      "format": "pe-rebuilder-module-map",
      "version": 2,
      "modules": [
        {"name": "KERNEL32.DLL", "base": "0x7ffb2a3c0000", "size": "0xc2000",
         "path": "C:\\\\Windows\\\\System32\\\\kernel32.dll",
         "exports": {"0x7ffb2a3d1000": "CreateFileW"},
         "forwarded": {"0x7ffb2c051230": "HeapAlloc"}},
        {"name": "helper.dll", "base": "0x10000000",
         "exports": {"0x10001000": "Init", "0x10001010": "#7"}}
      ]
    }

Each module has a ``name`` (a file name, used in the rebuilt import
directory) and a ``base`` load address (integer or ``"0x..."``/decimal
string), plus

* ``exports``: absolute address -> function name (``"#n"`` for an ordinal),
  for example read from the process memory, and/or
* ``path``: a PE file whose export directory is read and rebased to ``base``
  (only used when ``exports`` is absent; otherwise it is informational);
* ``forwarded`` (optional, with ``exports``): exports of this module that are
  forwarders, already resolved to the address of the function they lead to;
* ``size`` (optional): SizeOfImage of the module;
* ``hints`` (optional, with ``exports``, version 3): export name -> its index
  in the module's export name pointer table, the hint written into the
  hint/name entries of a rebuilt import directory.

In version 3 a value of ``exports`` or ``forwarded`` may also be a list of
names: every name (and ``"#n"`` ordinal) the module exports at that address,
the preferred one first.  Version 1 documents (exactly one of ``path`` and
``exports``, no ``size`` or ``forwarded``) and version 2 documents (no
``hints``, one name per address) are still accepted.  Parsing is strict:
unknown keys, duplicate keys, NaN/Infinity, nesting deeper than 32 levels and
oversized documents are rejected with :class:`ParseError`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Optional, Sequence, Union

from .constants import MAX_DLL_NAME_LENGTH, MAX_EXPORTS, MAX_IMAGE_SIZE, MAX_NAME_LENGTH, MAX_ORDINAL
from .errors import ParseError
from .strict_json import MAX_JSON_DEPTH, load_strict_json, parse_address, parse_text

__all__ = [
    "FORMAT",
    "MAX_ALIASES",
    "MAX_JSON_DEPTH",
    "MAX_MODULE_MAP_SIZE",
    "MAX_MODULES",
    "VERSION",
    "ModuleSpec",
    "dump_module_map",
    "module_spec_problem",
    "parse_module_map",
]

FORMAT = "pe-rebuilder-module-map"
VERSION = 3
VERSIONS = (1, 2, 3)
MAX_MODULE_MAP_SIZE = 64 * 1024 * 1024
MAX_MODULES = 4096
MAX_PATH_LENGTH = 4096
MAX_ALIASES = 1024
"""Most names one address of a module map may list."""
_TOP_KEYS = frozenset({"format", "version", "modules"})
_MODULE_KEYS_V1 = frozenset({"name", "base", "path", "exports"})
_MODULE_KEYS_V2 = frozenset({"name", "base", "path", "exports", "forwarded", "size"})
_MODULE_KEYS_V3 = _MODULE_KEYS_V2 | {"hints"}
_MODULE_KEYS = MappingProxyType({1: _MODULE_KEYS_V1, 2: _MODULE_KEYS_V2, 3: _MODULE_KEYS_V3})


@dataclass(frozen=True)
class ModuleSpec:
    """One module of a module map: at least one of ``path`` and ``exports`` is
    set; ``exports`` wins when both are.

    ``exports`` and ``forwarded`` give the preferred name of each address;
    ``aliases`` the other names the module exports at an address of either
    table, and ``hints`` the hint of each export name."""

    name: str
    base: int
    path: Optional[str] = None
    exports: Optional[dict[int, str]] = None
    size: int = 0
    forwarded: Optional[dict[int, str]] = None
    hints: Optional[dict[str, int]] = None
    aliases: Optional[dict[int, tuple[str, ...]]] = None

    @property
    def version(self) -> int:
        """The lowest module map version that can describe this module."""
        if self.hints or any(self.aliases.values() if self.aliases else ()):
            return 3
        if (self.path is not None) == (self.exports is not None) or bool(self.size) or self.forwarded is not None:
            return 2
        return 1

    @property
    def needs_version_2(self) -> bool:
        return self.version >= 2

    def names(self, address: int) -> tuple[str, ...]:
        """Every name of ``address`` (exports, then forwarded), the preferred first."""
        names = [(self.exports or {}).get(address), (self.forwarded or {}).get(address)]
        names += list((self.aliases or {}).get(address, ()))
        return tuple(dict.fromkeys(name for name in names if name is not None))


def _names(value: object, where: str, version: int) -> tuple[str, ...]:
    if isinstance(value, list) and version >= 3:
        if not value:
            raise ParseError(f"{where}: the list of names is empty")
        if len(value) > MAX_ALIASES:
            raise ParseError(f"{where}: more than {MAX_ALIASES} names")
        names = tuple(parse_text(item, where, MAX_NAME_LENGTH) for item in value)
        if len(set(names)) != len(names):
            raise ParseError(f"{where}: a name is listed twice")
        return names
    return (parse_text(value, where, MAX_NAME_LENGTH),)


def _export_table(item: object, where: str, version: int) -> tuple[dict[int, str], dict[int, tuple[str, ...]]]:
    if not isinstance(item, dict):
        raise ParseError(f"{where}: expected an object")
    if len(item) > MAX_EXPORTS:
        raise ParseError(f"{where}: more than {MAX_EXPORTS} entries")
    table: dict[int, str] = {}
    aliases: dict[int, tuple[str, ...]] = {}
    for key, value in item.items():
        address = parse_address(key, f"{where} {key[:40]!r}")
        if address in table:
            raise ParseError(f"{where}: address {address:#x} is listed twice")
        names = _names(value, f"{where} {key[:40]!r}", version)
        table[address] = names[0]
        if len(names) > 1:
            aliases[address] = names[1:]
    return table, aliases


def _hint_table(item: object, where: str) -> dict[str, int]:
    if not isinstance(item, dict):
        raise ParseError(f"{where}: expected an object")
    if len(item) > MAX_EXPORTS:
        raise ParseError(f"{where}: more than {MAX_EXPORTS} entries")
    hints: dict[str, int] = {}
    for key, value in item.items():
        name = parse_text(key, where, MAX_NAME_LENGTH)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ORDINAL:
            raise ParseError(f"{where} {name[:40]!r}: a hint is an integer from 0 to {MAX_ORDINAL}")
        hints[name] = value
    return hints


def _module(index: int, item: object, version: int) -> ModuleSpec:
    where = f"module {index}"
    if not isinstance(item, dict):
        raise ParseError(f"{where}: expected an object")
    unknown = set(item) - _MODULE_KEYS[version]
    if unknown:
        raise ParseError(f"{where}: unknown key(s) {', '.join(sorted(repr(key) for key in unknown))}")
    name = parse_text(item.get("name"), f"{where} name", MAX_DLL_NAME_LENGTH)
    if any(char in name for char in "\\/:"):
        raise ParseError(f"{where} name {name!r} must be a file name without a path")
    if "base" not in item:
        raise ParseError(f"{where}: missing base")
    base = parse_address(item["base"], f"{where} base")
    has_path, has_exports = "path" in item, "exports" in item
    if version == 1 and has_path == has_exports:
        raise ParseError(f"{where}: exactly one of path and exports is required")
    if not (has_path or has_exports):
        raise ParseError(f"{where}: a path or exports (or both) are required")
    path = parse_text(item["path"], f"{where} path", MAX_PATH_LENGTH) if has_path else None
    exports: Optional[dict[int, str]] = None
    aliases: dict[int, tuple[str, ...]] = {}
    if has_exports:
        exports, aliases = _export_table(item["exports"], f"{where} exports", version)
    forwarded = None
    if "forwarded" in item:
        if not has_exports:
            raise ParseError(f"{where}: forwarded requires exports")
        forwarded, more = _export_table(item["forwarded"], f"{where} forwarded", version)
        for address, names in more.items():
            known = aliases.get(address, ())
            aliases[address] = known + tuple(name for name in names if name not in known)
    hints = None
    if "hints" in item:
        if not has_exports:
            raise ParseError(f"{where}: hints require exports")
        hints = _hint_table(item["hints"], f"{where} hints")
    size = 0
    if "size" in item:
        size = parse_address(item["size"], f"{where} size")
        if size > MAX_IMAGE_SIZE:
            raise ParseError(f"{where} size {size:#x} exceeds the {MAX_IMAGE_SIZE:#x}-byte limit")
    return ModuleSpec(
        name=name,
        base=base,
        path=path,
        exports=exports,
        size=size,
        forwarded=forwarded,
        hints=hints,
        aliases=aliases or None,
    )


def parse_module_map(document: Union[str, bytes, bytearray]) -> list[ModuleSpec]:
    """Parse a module map (see the module docstring for the format)."""
    value = load_strict_json(document, "the module map", MAX_MODULE_MAP_SIZE)
    if not isinstance(value, dict):
        raise ParseError("the module map must be a JSON object")
    unknown = set(value) - _TOP_KEYS
    if unknown:
        raise ParseError(f"unknown top-level key(s) {', '.join(sorted(repr(key) for key in unknown))}")
    if value.get("format") != FORMAT:
        raise ParseError(f"the format field must be {FORMAT!r}")
    version = value.get("version")
    if isinstance(version, bool) or version not in VERSIONS:
        raise ParseError(f"unsupported module map version {version!r}")
    modules = value.get("modules")
    if not isinstance(modules, list):
        raise ParseError("modules must be a list")
    if len(modules) > MAX_MODULES:
        raise ParseError(f"more than {MAX_MODULES} modules")
    return [_module(index, item, version) for index, item in enumerate(modules)]


def _table(table: dict[int, str], spec: ModuleSpec) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for address in sorted(table):
        extra = (spec.aliases or {}).get(address, ())
        names = [table[address]] + [name for name in dict.fromkeys(extra) if name != table[address]]
        out[f"{address:#x}"] = names if len(names) > 1 else names[0]
    return out


def module_spec_problem(spec: ModuleSpec) -> Optional[str]:
    """Why the name, path or size of ``spec`` cannot be written to a module map
    (the checks :func:`parse_module_map` applies), or None when they can."""
    try:
        name = parse_text(spec.name, "the module name", MAX_DLL_NAME_LENGTH)
        if any(char in name for char in "\\/:"):
            raise ParseError(f"the module name {name!r} must be a file name without a path")
        if spec.path is not None:
            parse_text(spec.path, f"{name}: the path", MAX_PATH_LENGTH)
        if spec.size > MAX_IMAGE_SIZE:
            raise ParseError(f"{name}: size {spec.size:#x} exceeds the {MAX_IMAGE_SIZE:#x}-byte limit")
    except ParseError as exc:
        return str(exc)
    return None


def dump_module_map(modules: Sequence[ModuleSpec]) -> str:
    """Serialize ``modules`` so that :func:`parse_module_map` returns them again
    (in the lowest version that describes every module)."""
    items = []
    version = 1
    for spec in modules:
        if not isinstance(spec, ModuleSpec):
            raise ParseError(f"expected ModuleSpec, not {type(spec).__name__}")
        version = max(version, spec.version)
    for spec in modules:
        item: dict[str, Any] = {"name": spec.name, "base": f"{spec.base:#x}"}
        if spec.size:
            item["size"] = f"{spec.size:#x}"
        if spec.path is not None:
            item["path"] = spec.path
        if spec.exports is not None or spec.path is None:
            item["exports"] = _table(spec.exports or {}, spec)
        if spec.forwarded is not None:
            item["forwarded"] = _table(spec.forwarded, spec)
        if spec.hints:
            item["hints"] = {name: spec.hints[name] for name in sorted(spec.hints)}
        items.append(item)
    text = json.dumps({"format": FORMAT, "version": version, "modules": items}, indent=2, ensure_ascii=True)
    parse_module_map(text)  # never emit what cannot be read back
    return text + "\n"
