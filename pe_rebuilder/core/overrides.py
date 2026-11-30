"""Import overrides: hand-made corrections applied before the import directory
is built.

An override file is a UTF-8 JSON document::

    {
      "format": "pe-rebuilder-import-overrides",
      "version": 1,
      "mode": "merge",
      "slots": {
        "0x3010": "KERNEL32.dll!CreateFileW",
        "0x3018": "ws2_32.dll!#23",
        "0x3020": "drop"
      },
      "unresolved": {"0x3028": "0x7ff6a0001234"}
    }

Keys of ``slots`` are slot RVAs.  A value ``"module!function"`` (``"#n"`` for
an ordinal) imports the slot from that module; ``"drop"`` removes the slot from
the import directory.  With ``"mode": "merge"`` the overrides change what the
scan found; with ``"replace"`` only the listed slots are imported.
``unresolved`` is informational (written by the plugin for slots whose value
matched no export, so they can be moved into ``slots`` by hand) and is ignored
when the file is read.

Version 2 adds an optional ``"module"``: the file name of the module the
overrides are for (for example ``"unpacked.dll"``, or ``"image_7ff6a0000000"``
for a PE image found at an address), when that is not the module of the view
they are loaded into.  Version 1 files (without it) are still read.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional, Sequence, Union

from .constants import MAX_IMPORT_ENTRIES
from .errors import BuildError, ParseError
from .models import IATEntry, encode_dll_name, encode_function_name, parse_ordinal_name
from .strict_json import load_strict_json, parse_address, parse_text

__all__ = [
    "DROP",
    "FORMAT",
    "MODE_MERGE",
    "MODE_REPLACE",
    "VERSION",
    "ImportOverrides",
    "dump_import_overrides",
    "parse_import_overrides",
]

FORMAT = "pe-rebuilder-import-overrides"
VERSION = 2
VERSIONS = (1, 2)
DROP = "drop"
MODE_MERGE = "merge"
MODE_REPLACE = "replace"
MAX_OVERRIDES_SIZE = 16 * 1024 * 1024
_KEYS = frozenset({"format", "version", "mode", "slots", "unresolved"})
_KEYS_V2 = _KEYS | {"module"}
MAX_MODULE_NAME_LENGTH = 255
_IMPORT_TEXT_LIMIT = 4096 + 256


@dataclass(frozen=True)
class ImportOverrides:
    """``slots`` maps a slot RVA to ``(module, function)`` or to None (drop);
    ``module`` names the module the overrides are for ("" for the module of
    the view they are loaded into)."""

    mode: str = MODE_MERGE
    slots: dict[int, Optional[tuple[str, str]]] = field(default_factory=dict)
    module: str = ""

    @property
    def imports(self) -> dict[int, tuple[str, str]]:
        return {rva: value for rva, value in self.slots.items() if value is not None}

    @property
    def dropped(self) -> list[int]:
        return sorted(rva for rva, value in self.slots.items() if value is None)


def _import(text: str, where: str) -> Optional[tuple[str, str]]:
    if text.strip().lower() == DROP:
        return None
    module, bang, function = text.rpartition("!")
    module, function = module.strip(), function.strip()
    if not bang or not module or not function:
        raise ParseError(f'{where}: {text[:60]!r} is neither "module!function" nor "drop"')
    try:
        encode_dll_name(module)
        if function.startswith("#"):
            if parse_ordinal_name(function) is None:
                raise BuildError(f"{function!r} is not an ordinal between #0 and #65535")
        else:
            encode_function_name(function)
    except BuildError as exc:
        raise ParseError(f"{where}: {exc}") from None
    return module, function


def parse_import_overrides(document: Union[str, bytes, bytearray]) -> ImportOverrides:
    """Parse an override file (see the module docstring)."""
    value = load_strict_json(document, "the override file", MAX_OVERRIDES_SIZE)
    if not isinstance(value, dict):
        raise ParseError("the override file must be a JSON object")
    if value.get("format") != FORMAT:
        raise ParseError(f"the format field must be {FORMAT!r}")
    version = value.get("version")
    if isinstance(version, bool) or version not in VERSIONS:
        raise ParseError(f"unsupported override file version {version!r}")
    unknown = set(value) - (_KEYS if version == 1 else _KEYS_V2)
    if unknown:
        raise ParseError(f"unknown top-level key(s) {', '.join(sorted(repr(key) for key in unknown))}")
    module = ""
    if "module" in value:
        module = parse_text(value["module"], "module", MAX_MODULE_NAME_LENGTH).strip()
        if not module or any(char in module for char in "\\/:"):
            raise ParseError(f"module {module!r} must be a file name without a path")
    mode = value.get("mode", MODE_MERGE)
    if mode not in (MODE_MERGE, MODE_REPLACE):
        raise ParseError(f'mode must be "{MODE_MERGE}" or "{MODE_REPLACE}", not {mode!r}')
    slots_item = value.get("slots", {})
    if not isinstance(slots_item, dict):
        raise ParseError("slots must be an object")
    if len(slots_item) > MAX_IMPORT_ENTRIES:
        raise ParseError(f"more than {MAX_IMPORT_ENTRIES} slots")
    if "unresolved" in value and not isinstance(value["unresolved"], dict):
        raise ParseError("unresolved must be an object")
    slots: dict[int, Optional[tuple[str, str]]] = {}
    for key, text in slots_item.items():
        where = f"slot {key[:40]!r}"
        rva = parse_address(key, where, bits=32)
        if rva in slots:
            raise ParseError(f"{where}: RVA {rva:#x} is listed twice")
        slots[rva] = _import(parse_text(text, where, _IMPORT_TEXT_LIMIT), where)
    return ImportOverrides(mode=mode, slots=slots, module=module)


def dump_import_overrides(
    entries: Sequence[IATEntry],
    *,
    unresolved: Sequence[tuple[int, int]] = (),
    mode: str = MODE_MERGE,
    module: str = "",
) -> str:
    """An override file listing ``entries`` (and, informationally, the
    ``(rva, value)`` pairs of ``unresolved`` slots) that
    :func:`parse_import_overrides` reads back.  ``module`` names the module
    they are for when it is not the view's own (written as version 2)."""
    if mode not in (MODE_MERGE, MODE_REPLACE):
        raise ParseError(f"unknown override mode {mode!r}")
    slots = {f"{entry.rva:#x}": f"{entry.module}!{entry.name}" for entry in sorted(entries, key=lambda item: item.rva)}
    document: dict[str, object] = {"format": FORMAT, "version": 2 if module else 1}
    if module:
        document["module"] = module
    document.update(
        {
            "mode": mode,
            "slots": slots,
            "unresolved": {f"{rva:#x}": f"{value:#x}" for rva, value in sorted(unresolved)},
        }
    )
    text = json.dumps(document, indent=2, ensure_ascii=False)
    parse_import_overrides(text)  # never emit what cannot be read back
    return text + "\n"
