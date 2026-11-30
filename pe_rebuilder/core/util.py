"""Small integer helpers shared by the core modules."""

from __future__ import annotations

__all__ = ["align_down", "align_up", "is_power_of_two", "is_uint"]


def is_power_of_two(value: int) -> bool:
    """True for 1, 2, 4, 8, ... (``bool`` is not accepted as an integer)."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0 and value & (value - 1) == 0


def is_uint(value: object, bits: int) -> bool:
    """True when ``value`` is a plain ``int`` in ``[0, 2**bits)``."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < (1 << bits)


def align_up(value: int, alignment: int) -> int:
    """Round ``value`` up to a multiple of ``alignment`` (which must be positive)."""
    if alignment <= 0:
        raise ValueError("alignment must be positive")
    return -(-value // alignment) * alignment


def align_down(value: int, alignment: int) -> int:
    """Round ``value`` down to a multiple of ``alignment`` (which must be positive)."""
    if alignment <= 0:
        raise ValueError("alignment must be positive")
    return value // alignment * alignment
