"""Shared value types and name handling.

Import and export names are byte strings in a PE file.  They are exposed as
``str`` decoded with UTF-8 and the ``surrogateescape`` error handler, which maps
every byte sequence to a string and back without loss.  An import by ordinal is
written as ``"#<ordinal>"`` (for example ``"#17"``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Optional

from .constants import MAX_DLL_NAME_LENGTH, MAX_NAME_LENGTH, MAX_ORDINAL
from .errors import BuildError

__all__ = [
    "SOURCE_DELAY",
    "SOURCE_DIRECTORY",
    "SOURCE_LABELS",
    "SOURCE_OVERRIDE",
    "SOURCE_SCAN",
    "SOURCE_TRACED",
    "IATEntry",
    "decode_name",
    "encode_dll_name",
    "encode_function_name",
    "ordinal_name",
    "parse_ordinal_name",
]


def decode_name(raw: bytes) -> str:
    """Bytes of a PE name as ``str`` (lossless, see the module docstring)."""
    return raw.decode("utf-8", errors="surrogateescape")


def _encode(name: object, what: str, max_length: int) -> bytes:
    if not isinstance(name, str):
        raise BuildError(f"{what} must be a str, not {type(name).__name__}")
    try:
        raw = name.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError as exc:
        raise BuildError(f"{what} {name!r} cannot be encoded: {exc.reason}") from None
    if not raw:
        raise BuildError(f"{what} is empty")
    if b"\x00" in raw:
        raise BuildError(f"{what} {name!r} contains a NUL character")
    if len(raw) > max_length:
        raise BuildError(f"{what} is {len(raw)} bytes long; the limit is {max_length}")
    return raw


def encode_function_name(name: object) -> bytes:
    """Bytes of an imported function name; raises :class:`BuildError` if invalid."""
    return _encode(name, "function name", MAX_NAME_LENGTH)


def encode_dll_name(name: object) -> bytes:
    """Bytes of a DLL name for an import descriptor (a file name, not a path)."""
    raw = _encode(name, "DLL name", MAX_DLL_NAME_LENGTH)
    if any(char in raw for char in (b"\\", b"/", b":")):
        raise BuildError(f"DLL name {name!r} must be a file name without a path")
    return raw


def ordinal_name(ordinal: int) -> str:
    """The ``"#<ordinal>"`` form used for imports by ordinal."""
    return f"#{int(ordinal)}"


def parse_ordinal_name(name: str) -> Optional[int]:
    """The ordinal of a ``"#<decimal>"`` name (0-65535), else None."""
    if not isinstance(name, str) or len(name) < 2 or len(name) > 6 or name[0] != "#":
        return None
    digits = name[1:]
    if not digits.isascii() or not digits.isdigit():
        return None
    value = int(digits)
    return value if value <= MAX_ORDINAL else None


SOURCE_SCAN = "scan"
"""The slot holds the exact address of an export."""
SOURCE_TRACED = "traced"
"""The slot points to a stub that jumps to an export (API redirection)."""
SOURCE_DIRECTORY = "directory"
"""The slot is described by the import directory found in the memory image."""
SOURCE_DELAY = "delay"
"""The slot belongs to a delay-load descriptor and was imported normally."""
SOURCE_OVERRIDE = "override"
"""The slot was set by an import override file."""
SOURCE_LABELS = MappingProxyType(
    {
        SOURCE_SCAN: "exact",
        SOURCE_TRACED: "traced stub",
        SOURCE_DIRECTORY: "import directory",
        SOURCE_DELAY: "delay-load",
        SOURCE_OVERRIDE: "override",
    }
)


@dataclass(frozen=True, order=True)
class IATEntry:
    """One Import Address Table slot.

    ``rva`` is the slot's RVA in the image, ``module`` the DLL that provides the
    function and ``name`` the function name (``"#n"`` for an ordinal).
    ``address`` is the pointer value found in the slot by a scan, ``hint`` the
    index of the name in the exporting module's name table (0 when unknown) and
    ``source`` how the slot was identified (one of the ``SOURCE_*`` values).
    These three are informational and do not take part in comparisons.
    """

    rva: int
    module: str
    name: str
    address: int = field(default=0, compare=False)
    hint: int = field(default=0, compare=False)
    source: str = field(default=SOURCE_SCAN, compare=False)

    @property
    def ordinal(self) -> Optional[int]:
        return parse_ordinal_name(self.name)

    @property
    def is_ordinal(self) -> bool:
        return self.ordinal is not None

    @property
    def display_name(self) -> str:
        return f"{self.module}!{self.name}"
