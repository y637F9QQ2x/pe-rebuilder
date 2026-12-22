"""Checks and repairs of runtime state that a memory image carries in its
headers' data structures.

* :func:`analyze_relocations` validates the base relocation directory the way
  the loader walks it and checks that it matches the image (targets inside
  sections, relocated pointers that point into the image, coverage of the
  code).
* :func:`read_tls` lists the TLS callbacks, :func:`tls_patches` removes some.
* :func:`read_load_config` reads the security cookie and the Control Flow
  Guard function pointers, which hold values the CRT and the loader set at run
  time; :func:`load_config_patches` restores them.

Patches are ``(rva, bytes)`` pairs for the caller to write into the image.
Nothing here raises for malformed input; problems are reported.
"""

from __future__ import annotations

import struct
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Optional

from .byte_reader import Buffer
from .constants import (
    DIR_BASERELOC,
    DIR_EXCEPTION,
    DIR_LOAD_CONFIG,
    DIR_TLS,
    MACHINE_AMD64,
    MACHINE_I386,
    PAGE_SIZE,
    SCN_CNT_CODE,
    SCN_MEM_EXECUTE,
)
from .errors import Cancelled
from .pe_parser import PEHeader

__all__ = [
    "COOKIE_DEFAULT_32",
    "COOKIE_DEFAULT_64",
    "GUARD_CF_INSTRUMENTED",
    "LoadConfigReport",
    "PointerSlot",
    "RelocationReport",
    "TlsCallback",
    "TlsReport",
    "analyze_relocations",
    "infer_load_base",
    "load_config_patches",
    "read_load_config",
    "read_tls",
    "relocated_pointers",
    "tls_patches",
]

Patch = tuple[int, bytes]
CancelCallback = Callable[[], bool]

COOKIE_DEFAULT_32 = 0xBB40E64E
COOKIE_DEFAULT_64 = 0x00002B992DDFA232
GUARD_CF_INSTRUMENTED = 0x100
MAX_RELOCATION_ENTRIES = 1 << 22
MAX_RELOCATION_SLOTS = 2 * MAX_RELOCATION_ENTRIES
"""Most 16-bit relocation entries walked, ABSOLUTE (padding) entries included."""
MAX_TLS_CALLBACKS = 256
_MAX_PROBLEMS = 8
_CANCEL_POLL = 1 << 16
_DATA_WINDOW = 1 << 20
"""Bytes tested for non-zero data per C-level call (see :func:`_has_data`)."""

# Relocation types: IMAGE_REL_BASED_ABSOLUTE, HIGH, LOW, HIGHLOW, HIGHADJ, DIR64.
_ABSOLUTE, _HIGH, _LOW, _HIGHLOW, _HIGHADJ, _DIR64 = 0, 1, 2, 3, 4, 10
_WIDTH = MappingProxyType({_HIGH: 2, _LOW: 2, _HIGHLOW: 4, _HIGHADJ: 2, _DIR64: 8})
_VALID_TYPES = MappingProxyType(
    {MACHINE_I386: frozenset({0, 1, 2, 3, 4}), MACHINE_AMD64: frozenset({0, 1, 2, 3, 4, 10})}
)


def _u(blob: bytes, offset: int, size: int) -> Optional[int]:
    if offset < 0 or offset + size > len(blob):
        return None
    return int.from_bytes(blob[offset : offset + size], "little")


def _has_data(blob: bytes, start: int, stop: int, is_cancelled: Optional[CancelCallback] = None) -> bool:
    """True when ``blob[start:stop]`` holds a non-zero byte.  The test runs over
    windows of :data:`_DATA_WINDOW` bytes, so no single C-level call scans a
    whole large section (which would hold the GIL for a long time); the cancel
    callback is polled for each window."""
    for window in range(start, stop, _DATA_WINDOW):
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("relocation analysis cancelled")
        end = min(stop, window + _DATA_WINDOW)
        if blob.count(0, window, end) != end - window:
            return True
    return False


# ----------------------------------------------------------------- relocations


@dataclass(frozen=True)
class RelocationReport:
    """What :func:`analyze_relocations` found.

    * ``fatal``: the loader would reject the directory (the file would not load
      when it has to be relocated).
    * ``pointer_entries`` / ``in_image``: HIGHLOW and DIR64 entries, and how
      many of them hold a pointer into the image (a relocated pointer does).
    * ``sections``: sections that hold relocation targets;
      ``uncovered_code``: code sections with data but no relocation target.
    * ``stub_only``: every target lies in the section of the header entry point
      while other code sections have none - typical for relocations that only
      describe a packer's stub.
    """

    present: bool = False
    blocks: int = 0
    entries: int = 0
    problems: tuple[str, ...] = ()
    fatal: bool = False
    pointer_entries: int = 0
    in_image: int = 0
    sections: tuple[str, ...] = ()
    uncovered_code: tuple[str, ...] = ()
    stub_only: bool = False

    @property
    def mismatched(self) -> bool:
        """Most relocated pointers do not point into the image: the directory
        does not describe this image."""
        return self.pointer_entries >= 8 and self.in_image * 2 < self.pointer_entries

    @property
    def broken(self) -> bool:
        return self.fatal or self.mismatched


def analyze_relocations(
    image: Buffer, header: PEHeader, image_base: int, *, is_cancelled: Optional[CancelCallback] = None
) -> RelocationReport:
    """Validate the base relocation directory of the memory image ``image``
    loaded at ``image_base`` (see :class:`RelocationReport`).

    At most :data:`MAX_RELOCATION_SLOTS` 16-bit entries are walked (ABSOLUTE
    padding included); more make the directory fatal.  ``is_cancelled()`` is
    polled every 65,536 entries; a true result raises :class:`.errors.Cancelled`."""
    blob = bytes(image)
    directory = header.directory(DIR_BASERELOC)
    if not directory.is_present:
        return RelocationReport()
    problems: list[str] = []
    fatal_flags: list[bool] = []

    def problem(text: str, *, is_fatal: bool = False) -> None:
        if is_fatal:
            fatal_flags.append(True)
        if len(problems) < _MAX_PROBLEMS:
            problems.append(text)

    image_size = max(header.size_of_image, 1)
    start, end = directory.rva, directory.rva + directory.size
    if end > len(blob) or end > image_size:
        problem(f"the directory ({start:#x}+{directory.size:#x}) runs past the end of the image", is_fatal=True)
        end = min(end, len(blob))
    valid_types = _VALID_TYPES.get(header.machine)
    pointer_width = header.pointer_size
    blocks = entries = pointer_entries = in_image = 0
    scanned = 0
    exhausted = False
    target_sections: set[str] = set()
    position = start
    while position + 8 <= end and not exhausted:
        page, size = struct.unpack_from("<II", blob, position)
        if size < 8 or size % 2 or position + size > end:
            problem(f"the block at RVA {position:#x} has an invalid size {size:#x}", is_fatal=True)
            break
        blocks += 1
        if page >= image_size:
            problem(f"the block at RVA {position:#x} describes page {page:#x}, outside the image", is_fatal=True)
        elif page % PAGE_SIZE:
            problem(f"the block at RVA {position:#x} describes page {page:#x}, which is not page-aligned")
        count = (size - 8) // 2
        index = 0
        while index < count:
            scanned += 1
            if scanned > MAX_RELOCATION_SLOTS:
                problem(f"more than {MAX_RELOCATION_SLOTS} relocation entries", is_fatal=True)
                exhausted = True
                break
            if is_cancelled is not None and scanned % _CANCEL_POLL == 0 and is_cancelled():
                raise Cancelled("relocation analysis cancelled")
            entry = struct.unpack_from("<H", blob, position + 8 + 2 * index)[0]
            index += 1
            kind, offset = entry >> 12, entry & 0xFFF
            if kind == _ABSOLUTE:
                continue
            entries += 1
            if entries > MAX_RELOCATION_ENTRIES:
                problem(f"more than {MAX_RELOCATION_ENTRIES} relocations", is_fatal=True)
                break
            if valid_types is not None and kind not in valid_types:
                problem(f"relocation type {kind} at page {page:#x} is not valid for this machine", is_fatal=True)
                continue
            if kind == _HIGHADJ:
                index += 1  # the next entry holds the low half of the adjustment
            width = _WIDTH.get(kind, 0)
            target = page + offset
            if target + width > image_size:
                problem(f"relocation target {target:#x} is outside the image", is_fatal=True)
                continue
            section = header.section_for_rva(target)
            if section is None:
                if target >= header.size_of_headers:
                    problem(f"relocation target {target:#x} is not inside a section")
            else:
                target_sections.add(section.name)
            if kind in (_HIGHLOW, _DIR64) and width >= pointer_width:
                value = _u(blob, target, pointer_width)
                if value is not None:
                    pointer_entries += 1
                    if image_base <= value < image_base + len(blob):
                        in_image += 1
        position += size
    if position < end and not fatal_flags and blob[position:end].strip(b"\x00"):
        problem(f"{end - position} bytes at the end of the directory do not form a block", is_fatal=True)

    code_with_data = []
    for section in header.sections:
        if section.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE):
            if _has_data(blob, section.vaddr, min(len(blob), section.vaddr + section.virtual_extent), is_cancelled):
                code_with_data.append(section.name)
    uncovered = tuple(name for name in code_with_data if name not in target_sections)
    entry_section = header.section_for_rva(header.entry_point) if header.entry_point else None
    stub_only = bool(
        entry_section is not None
        and target_sections == {entry_section.name}
        and any(name != entry_section.name for name in uncovered)
    )
    return RelocationReport(
        present=True,
        blocks=blocks,
        entries=entries,
        problems=tuple(problems),
        fatal=bool(fatal_flags),
        pointer_entries=pointer_entries,
        in_image=in_image,
        sections=tuple(sorted(target_sections)),
        uncovered_code=uncovered,
        stub_only=stub_only,
    )


def relocated_pointers(
    image: Buffer, header: PEHeader, *, is_cancelled: Optional[CancelCallback] = None
) -> list[int]:
    """The values of the pointers the base relocation directory describes
    (HIGHLOW and DIR64 entries as wide as a pointer), in directory order.

    The walk stops at the first block the loader would reject; targets outside
    the image are skipped.  It stops after :data:`MAX_RELOCATION_ENTRIES`
    values or :data:`MAX_RELOCATION_SLOTS` 16-bit entries (ABSOLUTE padding
    included) and returns what it found up to there."""
    blob = bytes(image)
    directory = header.directory(DIR_BASERELOC)
    if not directory.is_present:
        return []
    end = min(directory.rva + directory.size, len(blob))
    width = header.pointer_size
    values: list[int] = []
    scanned = 0
    position = directory.rva
    while position + 8 <= end:
        page, size = struct.unpack_from("<II", blob, position)
        if size < 8 or size % 2 or position + size > end:
            break
        count = (size - 8) // 2
        index = 0
        while index < count:
            scanned += 1
            if scanned > MAX_RELOCATION_SLOTS:
                return values
            if is_cancelled is not None and scanned % _CANCEL_POLL == 0 and is_cancelled():
                raise Cancelled("reading the relocated pointers was cancelled")
            entry = struct.unpack_from("<H", blob, position + 8 + 2 * index)[0]
            index += 1
            kind, target = entry >> 12, page + (entry & 0xFFF)
            if kind == _HIGHADJ:
                index += 1  # the next entry holds the low half of the adjustment, as in analyze_relocations
                continue
            if kind in (_HIGHLOW, _DIR64) and _WIDTH[kind] >= width:
                value = _u(blob, target, width)
                if value is not None:
                    values.append(value)
                    if len(values) >= MAX_RELOCATION_ENTRIES:
                        return values
        position += size
    return values


MIN_INFERENCE_POINTERS = 8
"""Fewer relocated pointers than this are not enough to infer a load base."""
INFERENCE_QUORUM = 0.9
"""Share of the relocated pointers that must point into the image at the
inferred base."""
MAX_BASE_CANDIDATES = 4096
MAX_FUNCTION_STARTS = 1 << 21
"""Most exception directory records read to break a tie between bases."""
MAX_TIE_BREAK_WORK = 1 << 24
"""Most (tied base, function start or pointer value) pairs compared to break a
tie; above it the tie is not broken and no base is inferred."""
_BASE_ALIGNMENTS = (0x10000, PAGE_SIZE)


def _plausible_spans(header: PEHeader, size: int) -> list[tuple[int, int]]:
    """The sorted, merged ``[start, end)`` RVA ranges of the sections, clipped
    to ``[0, size)``: where a relocated pointer may point besides the image base
    (``__ImageBase``), not into the rest of the headers."""
    merged: list[list[int]] = []
    clipped = ((section.vaddr, min(section.vaddr + section.virtual_extent, size)) for section in header.sections)
    for start, end in sorted(clipped):
        if end <= start:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _function_starts(blob: bytes, header: PEHeader) -> frozenset[int]:
    """The function start RVAs (BeginAddress) the exception directory lists
    inside the image (from its first :data:`MAX_FUNCTION_STARTS` records)."""
    directory = header.directory(DIR_EXCEPTION)
    if not directory.is_present:
        return frozenset()
    stride = 12 if header.machine == MACHINE_AMD64 else 8
    end = min(directory.rva + directory.size, len(blob), directory.rva + stride * MAX_FUNCTION_STARTS)
    starts = (struct.unpack_from("<I", blob, at)[0] for at in range(directory.rva, end - 3, stride))
    return frozenset(start for start in starts if 0 < start < len(blob))


def _break_tie(
    blob: bytes,
    header: PEHeader,
    values: list[int],
    winners: list[int],
    is_cancelled: Optional[CancelCallback],
) -> Optional[list[int]]:
    """The tied bases at which the most relocated pointers land on function
    starts the exception directory lists (all of them when none does), or None
    when comparing them would take too much work."""
    starts = _function_starts(blob, header)
    multiplicity: dict[int, int] = {}
    for value in values:
        multiplicity[value] = multiplicity.get(value, 0) + 1
    if len(winners) * min(len(starts), len(multiplicity)) > MAX_TIE_BREAK_WORK:
        return None
    hits: dict[int, int] = {}
    for base in winners:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("load base inference cancelled")
        if len(starts) <= len(multiplicity):
            hits[base] = sum(multiplicity.get(base + start, 0) for start in starts)
        else:
            hits[base] = sum(count for value, count in multiplicity.items() if value - base in starts)
    most = max(hits.values())
    return [base for base in winners if hits[base] == most] if most else winners


def infer_load_base(
    image: Buffer,
    header: PEHeader,
    *,
    preferred: Optional[int] = None,
    is_cancelled: Optional[CancelCallback] = None,
) -> Optional[int]:
    """The address the image was relocated to, inferred from the values of
    its relocated pointers, or None when they do not tell.

    A loader that relocates an image adds the same delta to every pointer the
    relocation directory describes, so the pointers of an image relocated to
    ``L`` point into ``[L, L + SizeOfImage)``.  A manual mapper often relocates
    the image without updating ImageBase in its headers; this finds ``L``
    anyway.  ``preferred`` (typically the header's ImageBase or a base the
    user gave) is returned when it is consistent with the pointers.  Bases are
    looked for at 64 KiB alignment (the allocation granularity of Windows),
    then at page alignment; when several bases fit equally well, the one at
    which the most pointers land on function starts the exception directory
    lists wins, and when that does not tell either (or none is aligned), the
    result is None.  ``is_cancelled()`` is polled for every candidate base; a
    true result raises :class:`.errors.Cancelled`."""
    blob = bytes(image)
    values = sorted(relocated_pointers(blob, header, is_cancelled=is_cancelled))
    count = len(values)
    if count < MIN_INFERENCE_POINTERS:
        return None
    size = len(blob)  # not empty: it holds the relocated pointers
    quorum = max(1, int(count * INFERENCE_QUORUM + 0.999999))

    def inside(base: int) -> int:
        """Pointers in ``[base, base + size)``."""
        return bisect_left(values, base + size) - bisect_left(values, base)

    if preferred is not None and inside(preferred) >= quorum:
        return preferred
    def poll(index: int) -> None:
        if is_cancelled is not None and index % _CANCEL_POLL == 0 and is_cancelled():
            raise Cancelled("load base inference cancelled")

    # The largest number of pointers that fit one image-sized window; the
    # windows themselves are only collected once that number makes a quorum.
    best, low = 0, 0
    for high in range(count):
        poll(high)
        while values[high] - values[low] >= size:
            low += 1
        best = max(best, high - low + 1)
    if best < quorum:
        return None
    windows: list[tuple[int, int]] = []
    low = 0
    for high in range(count):
        poll(high)
        while values[high] - values[low] >= size:
            low += 1
        if high - low + 1 == best:
            windows.append((low, high))
    # Each best window allows the bases values[high] - size < base <= values[low].
    intervals: list[list[int]] = []
    for first, last in sorted((max(0, values[high] - size + 1), values[low]) for low, high in windows):
        if intervals and first <= intervals[-1][1] + 1:
            intervals[-1][1] = max(intervals[-1][1], last)
        else:
            intervals.append([first, last])
    # A pointer at RVA r = value - base counts when 0 <= r < size and r is 0 or
    # inside a section: that is the pointers in [base + start, base + end) for
    # each merged section span, plus those equal to base when no span covers 0.
    spans = _plausible_spans(header, size)
    zero_covered = bool(spans) and spans[0][0] == 0

    def score(base: int) -> int:
        total = 0
        for start, end in spans:
            total += bisect_left(values, base + end) - bisect_left(values, base + start)
        if not zero_covered:
            total += bisect_right(values, base) - bisect_left(values, base)
        return total

    for alignment in _BASE_ALIGNMENTS:
        candidates: list[int] = []
        for first, last in intervals:
            base = last - last % alignment
            while base >= first:
                candidates.append(base)
                if len(candidates) > MAX_BASE_CANDIDATES:
                    return None
                base -= alignment
        if not candidates:
            continue
        scored: dict[int, int] = {}
        for base in candidates:
            if is_cancelled is not None and is_cancelled():
                raise Cancelled("load base inference cancelled")
            scored[base] = score(base)
        # (A preferred base among them would have met the quorum above.)
        top = max(scored.values())
        winners = sorted(base for base, points in scored.items() if points == top)
        if len(winners) > 1:  # break a tie with the pointers that land on function starts
            broken = _break_tie(blob, header, values, winners, is_cancelled)
            if broken is None:
                return None
            winners = broken
        return winners[0] if len(winners) == 1 else None
    return None


# ------------------------------------------------------------------------ TLS


@dataclass(frozen=True)
class TlsCallback:
    """One entry of the callback array: its slot, the callback's address, its
    RVA (None when outside the image) and the section holding it."""

    slot_rva: int
    address: int
    rva: Optional[int]
    section: str


@dataclass(frozen=True)
class TlsReport:
    present: bool = False
    array_rva: int = 0
    callbacks: tuple[TlsCallback, ...] = ()
    problems: tuple[str, ...] = ()
    truncated: bool = False
    """True when the array holds more than :data:`MAX_TLS_CALLBACKS`
    callbacks and only the first ones are in ``callbacks``."""


def read_tls(image: Buffer, header: PEHeader, image_base: int) -> TlsReport:
    """The TLS directory's callback array (``AddressOfCallBacks``)."""
    blob = bytes(image)
    directory = header.directory(DIR_TLS)
    if not directory.rva:
        return TlsReport()
    size = header.pointer_size
    field = directory.rva + 3 * size  # StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex
    array_va = _u(blob, field, size)
    if array_va is None:
        return TlsReport(True, problems=(f"the TLS directory at RVA {directory.rva:#x} is outside the image",))
    if array_va == 0:
        return TlsReport(True)
    array_rva = array_va - image_base
    if not 0 <= array_rva < len(blob):
        return TlsReport(True, problems=(f"the TLS callback array at {array_va:#x} is outside the image",))
    callbacks = []
    problems = []
    truncated = False
    for index in range(MAX_TLS_CALLBACKS + 1):
        slot = array_rva + index * size
        value = _u(blob, slot, size)
        if value is None:
            problems.append("the TLS callback array runs past the end of the image")
            break
        if value == 0:
            break
        if index == MAX_TLS_CALLBACKS:
            problems.append(
                f"more than {MAX_TLS_CALLBACKS} TLS callbacks (at least {MAX_TLS_CALLBACKS + 1}); only the first "
                f"{MAX_TLS_CALLBACKS} were read"
            )
            truncated = True
            break
        rva = value - image_base
        inside = 0 <= rva < len(blob)
        section = header.section_for_rva(rva) if inside else None
        callbacks.append(TlsCallback(slot, value, rva if inside else None, section.name if section else ""))
    return TlsReport(True, array_rva, tuple(callbacks), tuple(problems), truncated)


def tls_patches(report: TlsReport, keep: Callable[[TlsCallback], bool], pointer_size: int) -> list[Patch]:
    """Rewrite the callback array with only the callbacks ``keep`` accepts
    (in their order), zero-terminated.  No patch when all are kept, nor when
    the array was only partly read (``report.truncated``) and some are kept:
    the terminator would then also disable the callbacks that were not read."""
    kept = [callback for callback in report.callbacks if keep(callback)]
    if len(kept) == len(report.callbacks) or (report.truncated and kept):
        return []
    fmt = "<Q" if pointer_size == 8 else "<I"
    data = b"".join(struct.pack(fmt, callback.address) for callback in kept)
    data += bytes(pointer_size * (len(report.callbacks) - len(kept)))
    return [(report.array_rva, data)]


# ---------------------------------------------------------------- load config


@dataclass(frozen=True)
class PointerSlot:
    """A load config field that holds the address of a function pointer
    variable: ``slot_rva`` is that variable, ``value`` what it holds."""

    label: str
    kind: str  # "check" or "dispatch"
    slot_rva: int
    value: int
    in_image: bool


@dataclass(frozen=True)
class LoadConfigReport:
    present: bool = False
    size: int = 0
    cookie_rva: int = 0
    cookie_value: Optional[int] = None
    cookie_default: int = 0
    guard_flags: Optional[int] = None
    cfg_slots: tuple[PointerSlot, ...] = ()
    problems: tuple[str, ...] = ()

    @property
    def cookie_changed(self) -> bool:
        return self.cookie_value is not None and self.cookie_value != self.cookie_default

    @property
    def runtime_cfg_slots(self) -> list[PointerSlot]:
        """CFG pointer variables that hold an address outside the image (a
        function of ntdll put there by the loader)."""
        return [slot for slot in self.cfg_slots if slot.value and not slot.in_image]

    @property
    def cfg_instrumented(self) -> bool:
        return self.guard_flags is not None and bool(self.guard_flags & GUARD_CF_INSTRUMENTED)


# (field name, offset in IMAGE_LOAD_CONFIG_DIRECTORY32, offset in ...64, kind)
_CFG_FIELDS = (
    ("GuardCFCheckFunctionPointer", 0x48, 0x70, "check"),
    ("GuardCFDispatchFunctionPointer", 0x4C, 0x78, "dispatch"),
    ("GuardXFGCheckFunctionPointer", 0xAC, 0x118, "check"),
    ("GuardXFGDispatchFunctionPointer", 0xB0, 0x120, "dispatch"),
    ("GuardXFGTableDispatchFunctionPointer", 0xB4, 0x128, "dispatch"),
)
_COOKIE_OFFSET = (0x3C, 0x58)
_GUARD_FLAGS_OFFSET = (0x58, 0x90)


def read_load_config(image: Buffer, header: PEHeader, image_base: int) -> LoadConfigReport:
    """Security cookie, GuardFlags and CFG pointer variables of the load config."""
    blob = bytes(image)
    directory = header.directory(DIR_LOAD_CONFIG)
    if not directory.rva:
        return LoadConfigReport()
    wide = header.pointer_size == 8
    size = header.pointer_size
    default = COOKIE_DEFAULT_64 if wide else COOKIE_DEFAULT_32
    base = directory.rva
    struct_size = _u(blob, base, 4)
    if struct_size is None:
        return LoadConfigReport(True, problems=(f"the load config at RVA {base:#x} is outside the image",))
    struct_size = min(struct_size, max(0, len(blob) - base))
    problems: list[str] = []

    def field(offset: int, width: int) -> Optional[int]:
        if offset + width > struct_size:
            return None
        return _u(blob, base + offset, width)

    cookie_rva = 0
    cookie_value: Optional[int] = None
    cookie_va = field(_COOKIE_OFFSET[wide], size)
    if cookie_va:
        rva = cookie_va - image_base
        value = _u(blob, rva, size) if 0 <= rva else None
        if value is None:
            problems.append(f"the security cookie at {cookie_va:#x} is outside the image")
        else:
            cookie_rva, cookie_value = rva, value
    guard_flags = field(_GUARD_FLAGS_OFFSET[wide], 4)
    slots = []
    for label, offset32, offset64, kind in _CFG_FIELDS:
        pointer_va = field(offset64 if wide else offset32, size)
        if not pointer_va:
            continue
        rva = pointer_va - image_base
        value = _u(blob, rva, size) if 0 <= rva else None
        if value is None:
            problems.append(f"{label} points to {pointer_va:#x}, outside the image")
            continue
        slots.append(PointerSlot(label, kind, rva, value, image_base <= value < image_base + len(blob)))
    return LoadConfigReport(
        present=True,
        size=struct_size,
        cookie_rva=cookie_rva,
        cookie_value=cookie_value,
        cookie_default=default,
        guard_flags=guard_flags,
        cfg_slots=tuple(slots),
        problems=tuple(problems),
    )


def load_config_patches(
    report: LoadConfigReport,
    pointer_size: int,
    image_base: int,
    *,
    reset_cookie: bool,
    stubs: Optional[tuple[Optional[int], Optional[int]]] = None,
) -> tuple[list[Patch], list[str], list[str]]:
    """Patches that restore the security cookie's default value (with
    ``reset_cookie``) and point every CFG pointer variable that holds a
    run-time address at a ``ret`` (check) or ``jmp rax`` (dispatch) stub
    inside the image (``stubs`` = :func:`.code_refs.find_nop_stubs`).

    Returns ``(patches, labels of restored CFG pointers, labels that could not
    be restored)``."""
    fmt = "<Q" if pointer_size == 8 else "<I"
    patches: list[Patch] = []
    restored: list[str] = []
    missing: list[str] = []
    if reset_cookie and report.cookie_changed:
        patches.append((report.cookie_rva, struct.pack(fmt, report.cookie_default)))
    if stubs is not None:
        ret, jump = stubs
        for slot in report.runtime_cfg_slots:
            stub = ret if slot.kind == "check" else jump
            if stub is None:
                missing.append(slot.label)
                continue
            patches.append((slot.slot_rva, struct.pack(fmt, image_base + stub)))
            restored.append(slot.label)
    return patches, restored, missing
