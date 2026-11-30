"""The overlay of a PE file: data after the last section's raw data.

Installers and self-extracting programs (NSIS, Inno Setup, AutoIt,
PyInstaller and the like) append their payload to the executable and read it
back from their own file at run time.  The overlay is not part of the memory
image, so the rebuilder takes it from the original file.  An Authenticode
certificate (the Security directory, a file offset) at the end of the file is
not part of the overlay: the rebuilt file is not signed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from .byte_reader import Buffer
from .checksum import checksum_field_offset, pe_checksum
from .constants import DIR_SECURITY, MAX_IMAGE_SIZE
from .errors import BuildError
from .pe_parser import PEHeader, effective_raw_offset, parse_pe_header

__all__ = ["Overlay", "append_overlay", "find_overlay"]


@dataclass(frozen=True)
class Overlay:
    """``data`` was found at file offset ``offset``; ``certificate_size`` bytes
    of an Authenticode certificate were left out."""

    data: bytes = b""
    offset: int = 0
    certificate_size: int = 0


def find_overlay(file_data: Buffer, header: Optional[PEHeader] = None) -> Overlay:
    """The overlay of the PE file ``file_data`` (empty when there is none)."""
    blob = bytes(file_data)
    if header is None:
        header = parse_pe_header(blob)
    end = min(header.size_of_headers, len(blob))
    for section in header.sections:
        if section.raw_size:
            end = max(end, effective_raw_offset(section, header.file_alignment) + section.raw_size)
    end = min(end, len(blob))
    if end >= len(blob):
        return Overlay(offset=end)
    security = header.directory(DIR_SECURITY)
    if security.is_present and security.rva >= end:
        cert_start = min(security.rva, len(blob))
        cert_end = min(security.rva + security.size, len(blob))
        data = blob[end:cert_start] + blob[cert_end:]
        return Overlay(data, end, cert_end - cert_start)
    return Overlay(blob[end:], end, 0)


def append_overlay(pe_data: Buffer, overlay: Buffer) -> bytes:
    """``pe_data`` followed by ``overlay``, with the checksum recomputed."""
    combined = bytearray(pe_data)
    extra = bytes(overlay)
    if not extra:
        return bytes(combined)
    if len(combined) + len(extra) > MAX_IMAGE_SIZE:
        raise BuildError(f"the file with its overlay would exceed {MAX_IMAGE_SIZE:#x} bytes")
    combined += extra
    offset = checksum_field_offset(combined)
    if offset is not None:
        struct.pack_into("<I", combined, offset, pe_checksum(combined, offset))
    return bytes(combined)
