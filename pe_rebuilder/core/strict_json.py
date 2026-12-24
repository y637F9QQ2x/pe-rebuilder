"""Strict JSON loading for the plugin's own file formats.

Duplicate keys, NaN/Infinity, oversized numbers, nesting deeper than
:data:`MAX_JSON_DEPTH` levels and oversized documents are rejected with
:class:`ParseError`; so is anything that is not UTF-8 text.
"""

from __future__ import annotations

import json
from typing import Any, Union

from .errors import ParseError

__all__ = ["MAX_JSON_DEPTH", "MAX_NUMBER_LENGTH", "load_strict_json", "parse_address", "parse_text"]

MAX_JSON_DEPTH = 32
MAX_NUMBER_LENGTH = 40


def _check_depth(text: str, what: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ParseError(f"{what} nests deeper than {MAX_JSON_DEPTH} levels")
        elif char in "]}":
            depth -= 1


def load_strict_json(document: Union[str, bytes, bytearray], what: str, max_size: int) -> Any:
    """Decode ``document`` (``what`` names it in error messages, for example
    ``"the module map"``)."""
    if isinstance(document, (bytes, bytearray)):
        if len(document) > max_size:
            raise ParseError(f"{what} is larger than {max_size} bytes")
        try:
            text = bytes(document).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ParseError(f"{what} is not UTF-8: {exc.reason}") from None
    elif isinstance(document, str):
        text = document[1:] if document.startswith("\ufeff") else document
    else:
        raise ParseError(f"expected str or bytes, not {type(document).__name__}")
    if len(text) > max_size:
        raise ParseError(f"{what} is larger than {max_size} characters")
    _check_depth(text, what)

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ParseError(f"duplicate key {key!r} in {what}")
            result[key] = value
        return result

    def reject_constant(name: str) -> Any:
        raise ParseError(f"{name} is not allowed in {what}")

    def number(text: str, convert: Any) -> Any:
        if len(text) > MAX_NUMBER_LENGTH:
            raise ParseError(f"the number {text[:20]}... is too long")
        return convert(text)

    try:
        return json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=reject_constant,
            parse_int=lambda value: number(value, int),
            parse_float=lambda value: number(value, float),
        )
    except ParseError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ParseError(f"{what} is not valid JSON: {exc}") from None


def parse_address(value: object, where: str, bits: int = 64) -> int:
    """An unsigned integer given as a JSON integer or a ``"0x..."``/decimal string."""
    if isinstance(value, bool):
        raise ParseError(f"{where}: expected an address, got a boolean")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if len(text) > MAX_NUMBER_LENGTH:
            raise ParseError(f"{where}: {value[:40]!r}... is not an address")
        try:
            if text.lower().startswith("0x"):
                if not text[2:] or not all(char in "0123456789abcdefABCDEF" for char in text[2:]):
                    raise ValueError
                number = int(text[2:], 16)
            else:
                if not text.isascii() or not text.isdigit():
                    raise ValueError
                number = int(text, 10)
        except ValueError:
            raise ParseError(f"{where}: {value[:40]!r} is not an address") from None
    else:
        raise ParseError(f"{where}: expected an address, got {type(value).__name__}")
    if not 0 <= number < 1 << bits:
        raise ParseError(f"{where}: address {number:#x} does not fit in {bits} bits")
    return number


def parse_text(value: object, where: str, max_length: int) -> str:
    """A non-empty string without NUL characters, at most ``max_length`` long."""
    if not isinstance(value, str) or not value:
        raise ParseError(f"{where}: expected a non-empty string")
    if len(value) > max_length:
        raise ParseError(f"{where}: longer than {max_length} characters")
    if "\x00" in value:
        raise ParseError(f"{where}: contains a NUL character")
    return value
