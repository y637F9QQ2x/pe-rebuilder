"""Bounds-checked reads by RVA over a PE image.

:class:`RegionSpace` serves a memory image, a file (sections mapped the way the
loader maps them) or any set of byte regions.  :class:`CallbackSpace` reads
through a caller-supplied ``read(address, size)`` function, for example a
debugger's view of a live process, with a bounded per-instance page cache.

Every read either returns exactly the requested bytes or raises
:class:`ParseError`.
"""

from __future__ import annotations

import bisect
from typing import Callable, Iterable, Optional

from .byte_reader import U16, U32, U64, Buffer
from .constants import MAX_IMAGE_SIZE, PAGE_SIZE
from .errors import ParseError
from .pe_parser import PEHeader, effective_raw_offset, parse_pe_header
from .util import align_up

__all__ = ["MAX_READ_SIZE", "AddressSpace", "CallbackSpace", "RegionSpace", "ReadFunction"]

MAX_READ_SIZE = 0x4000000
"""Largest single read served (64 MiB); larger requests are malformed input."""

_CSTRING_PROBE = 0x100
"""Bytes copied first when looking for a string's terminator (most names are
shorter); only a longer string copies up to its ``max_length``."""

ReadFunction = Callable[[int, int], Optional[bytes]]


def _byte_view(data: Buffer, size: int) -> memoryview:
    """``data[:size]`` as a read-only byte view.

    Immutable input (bytes, or a read-only view) is shared, so any number of
    regions over one file cost no copies; a mutable buffer is copied once, so
    that later changes to it are not seen."""
    view = memoryview(data).cast("B")
    if view.readonly:
        return view[:size]
    return memoryview(bytes(view[:size]))


def _check_request(rva: object, size: object) -> None:
    if not isinstance(rva, int) or not isinstance(size, int) or isinstance(rva, bool) or isinstance(size, bool):
        raise ParseError("RVA and size must be integers")
    if rva < 0 or size < 0:
        raise ParseError(f"negative RVA or size ({rva:#x}, {size:#x})")
    if size > MAX_READ_SIZE:
        raise ParseError(f"read of {size:#x} bytes exceeds the {MAX_READ_SIZE:#x}-byte limit")


class AddressSpace:
    """Common accessors; subclasses implement :meth:`read` and :meth:`cstring`."""

    def read(self, rva: int, size: int) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError

    def cstring(self, rva: int, max_length: int) -> bytes:  # pragma: no cover - abstract
        raise NotImplementedError

    def u16(self, rva: int) -> int:
        return U16.unpack(self.read(rva, 2))[0]

    def u32(self, rva: int) -> int:
        return U32.unpack(self.read(rva, 4))[0]

    def u64(self, rva: int) -> int:
        return U64.unpack(self.read(rva, 8))[0]

    def ptr(self, rva: int, size: int) -> int:
        if size == 4:
            return self.u32(rva)
        if size == 8:
            return self.u64(rva)
        raise ParseError(f"unsupported pointer size {size}")


class RegionSpace(AddressSpace):
    """RVAs served from non-overlapping regions ``(rva, virtual_size, data)``.

    ``data`` may be shorter than ``virtual_size``; the rest of the region reads as
    zeros, like the zero-filled tail of a section.  Overlapping regions are
    clipped so that the one with the lower start (or, for equal starts, the one
    given first) wins.

    Region data is held as read-only views: regions cut from one immutable
    buffer share it instead of copying it, so a file whose sections all map
    the same raw data costs the size of the file, not of every section.
    """

    def __init__(self, regions: Iterable[tuple[int, int, Buffer]]) -> None:
        items: list[tuple[int, int, memoryview]] = []
        for start, size, data in regions:
            if not isinstance(start, int) or not isinstance(size, int) or start < 0 or size < 0:
                raise ParseError("region start and size must be non-negative integers")
            if size:
                items.append((start, size, _byte_view(data, size)))
        items.sort(key=lambda item: item[0])
        regions_out: list[tuple[int, int, memoryview]] = []
        previous_end = 0
        for start, size, data in items:
            end = start + size
            if end <= previous_end:
                continue
            if start < previous_end:
                data = data[previous_end - start :]
                start = previous_end
            regions_out.append((start, end - start, data))
            previous_end = end
        self._regions = regions_out
        self._starts = [region[0] for region in regions_out]

    @classmethod
    def for_mapped(cls, data: Buffer) -> RegionSpace:
        """A memory image: RVA == offset."""
        return cls([(0, len(data), data)])

    @classmethod
    def for_file(cls, data: Buffer, header: Optional[PEHeader] = None) -> RegionSpace:
        """A file mapped section by section the way the loader maps it."""
        if header is None:
            header = parse_pe_header(data)
        # One immutable copy at most (none for bytes); every region is a view of it.
        blob = memoryview(bytes(data))
        regions: list[tuple[int, int, Buffer]] = []
        alignment = header.section_alignment if header.section_alignment > 0 else PAGE_SIZE
        for section in header.sections:
            extent = section.virtual_extent
            if not extent:
                continue
            virtual = min(align_up(extent, alignment), MAX_IMAGE_SIZE)
            offset = effective_raw_offset(section, header.file_alignment)
            length = min(section.raw_size, virtual)
            regions.append((section.vaddr, virtual, blob[offset : offset + length]))
        headers = min(header.size_of_headers, len(blob))
        if headers:
            # Listed last so that sections win where a malformed header overlaps them.
            first = min((section.vaddr for section in header.sections if section.virtual_extent), default=headers)
            headers = min(headers, max(first, 1))
            regions.append((0, headers, blob[:headers]))
        return cls(regions)

    @property
    def regions(self) -> list[tuple[int, int]]:
        """``(rva, virtual_size)`` of every region, sorted."""
        return [(start, size) for start, size, _ in self._regions]

    def _region(self, rva: int) -> tuple[int, int, memoryview]:
        index = bisect.bisect_right(self._starts, rva) - 1
        if index < 0:
            raise ParseError(f"RVA {rva:#x} is not mapped")
        start, size, data = self._regions[index]
        if rva >= start + size:
            raise ParseError(f"RVA {rva:#x} is not mapped")
        return start, size, data

    def read(self, rva: int, size: int) -> bytes:
        _check_request(rva, size)
        if size == 0:
            return b""
        start, region_size, data = self._region(rva)
        if rva + size > start + region_size:
            raise ParseError(f"read of {size:#x} bytes at RVA {rva:#x} runs past the end of its region")
        relative = rva - start
        chunk = bytes(data[relative : relative + size])  # at most MAX_READ_SIZE bytes
        if len(chunk) < size:
            chunk += bytes(size - len(chunk))
        return chunk

    def cstring(self, rva: int, max_length: int) -> bytes:
        _check_request(rva, 0)
        if not isinstance(max_length, int) or max_length <= 0:
            raise ParseError("max_length must be a positive integer")
        start, region_size, data = self._region(rva)
        relative = rva - start
        window = min(region_size - relative, max_length + 1)
        if relative >= len(data):
            return b""
        end = min(len(data), relative + window)
        # A view has no find(): copy a short probe first, then (for a longer
        # string) the whole window, which is at most max_length + 1 bytes.
        segment = bytes(data[relative : min(end, relative + _CSTRING_PROBE)])
        terminator = segment.find(b"\x00")
        if terminator < 0 and relative + len(segment) < end:
            segment = bytes(data[relative:end])
            terminator = segment.find(b"\x00")
        if terminator >= 0:
            return segment[:terminator]
        if relative + window > len(data):
            return segment  # the zero-filled tail terminates the string
        raise ParseError(f"unterminated or oversized string at RVA {rva:#x}")


class CallbackSpace(AddressSpace):
    """RVAs relative to ``base`` read through ``read_fn(address, size)``.

    Memory is fetched one page at a time; a page may come back short (the rest is
    unreadable) or empty.  Reading unreadable bytes raises :class:`ParseError`, as
    does any exception raised by ``read_fn``.
    """

    def __init__(
        self,
        read_fn: ReadFunction,
        base: int,
        *,
        size_limit: int = MAX_IMAGE_SIZE,
        page_size: int = PAGE_SIZE,
        max_cached_pages: int = 4096,
    ) -> None:
        if not callable(read_fn):
            raise TypeError("read_fn must be callable")
        if not isinstance(base, int) or base < 0 or base >= 1 << 64:
            raise ParseError("base must be a 64-bit unsigned integer")
        if not isinstance(size_limit, int) or size_limit <= 0:
            raise ParseError("size_limit must be positive")
        if not isinstance(page_size, int) or page_size <= 0 or page_size & (page_size - 1):
            raise ParseError("page_size must be a power of two")
        self._read = read_fn
        self._base = base
        self._limit = min(size_limit, (1 << 64) - base)
        self._page_size = page_size
        self._max_pages = max(1, int(max_cached_pages))
        self._cache: dict[int, bytes] = {}

    @property
    def base(self) -> int:
        return self._base

    def _page(self, index: int) -> bytes:
        cached = self._cache.get(index)
        if cached is not None:
            return cached
        address = self._base + index * self._page_size
        size = min(self._page_size, self._limit - index * self._page_size)
        try:
            data = self._read(address, size)
        except Exception as exc:  # the callable belongs to the caller
            raise ParseError(f"reading memory at {address:#x} failed: {exc}") from exc
        if data is None:
            data = b""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ParseError(f"the memory reader returned {type(data).__name__}, not bytes")
        page = bytes(data[:size])
        if len(self._cache) >= self._max_pages:
            self._cache.pop(next(iter(self._cache)))
        self._cache[index] = page
        return page

    def read(self, rva: int, size: int) -> bytes:
        _check_request(rva, size)
        if rva + size > self._limit:
            raise ParseError(f"read of {size:#x} bytes at RVA {rva:#x} exceeds the image limit")
        out = bytearray()
        position, end = rva, rva + size
        while position < end:
            index, relative = divmod(position, self._page_size)
            page = self._page(index)
            take = min(self._page_size - relative, end - position)
            if relative + take > len(page):
                raise ParseError(f"memory at {self._base + position:#x} is not readable")
            out += page[relative : relative + take]
            position += take
        return bytes(out)

    def read_prefix(self, rva: int, size: int) -> bytes:
        """Up to ``size`` bytes from ``rva``, stopping at the first unreadable byte."""
        _check_request(rva, size)
        out = bytearray()
        position, end = rva, min(rva + size, self._limit)
        while position < end:
            index, relative = divmod(position, self._page_size)
            page = self._page(index)
            take = min(len(page) - relative, end - position)
            if take <= 0:
                break
            out += page[relative : relative + take]
            position += take
            if relative + take < self._page_size and position < end:
                break  # the page came back short
        return bytes(out)

    def cstring(self, rva: int, max_length: int) -> bytes:
        _check_request(rva, 0)
        if not isinstance(max_length, int) or max_length <= 0:
            raise ParseError("max_length must be a positive integer")
        out = bytearray()
        position = rva
        while len(out) <= max_length:
            if position >= self._limit:
                raise ParseError(f"string at RVA {rva:#x} runs past the image limit")
            index, relative = divmod(position, self._page_size)
            page = self._page(index)
            if relative >= len(page):
                raise ParseError(f"memory at {self._base + position:#x} is not readable")
            chunk = page[relative:]
            terminator = chunk.find(b"\x00")
            if terminator >= 0:
                out += chunk[:terminator]
                if len(out) > max_length:
                    break
                return bytes(out)
            out += chunk
            position += len(chunk)
        raise ParseError(f"unterminated or oversized string at RVA {rva:#x}")
