"""Exception hierarchy of the PE Rebuilder core.

Every error the core raises on purpose derives from :class:`PERebuilderError`, so
callers can separate "the input is bad" from programming errors.  Malformed input
never surfaces as ``IndexError``, ``struct.error``, ``RecursionError`` or
``MemoryError``.
"""

from __future__ import annotations

__all__ = [
    "BuildError",
    "Cancelled",
    "LayoutError",
    "PERebuilderError",
    "ParseError",
    "ScanError",
]


class PERebuilderError(Exception):
    """Base class of every error raised on purpose by the core."""


class ParseError(PERebuilderError):
    """Input bytes are truncated, malformed or exceed a hard limit."""


class LayoutError(PERebuilderError):
    """A section layout cannot be converted (bad alignment, overlap, size limit)."""


class BuildError(PERebuilderError):
    """Invalid input to a builder or writer (bad names, overlapping slots, no room)."""


class ScanError(PERebuilderError):
    """Invalid arguments for an IAT scan."""


class Cancelled(PERebuilderError):
    """The caller's cancellation callback asked the operation to stop."""
