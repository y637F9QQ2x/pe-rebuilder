"""Find Import Address Table slots in a memory image.

After the loader has resolved a module's imports, its IAT is an array of
pointer-sized slots holding the addresses of functions exported by other
modules, with a NULL slot after each DLL's thunks.  :func:`scan_iat` walks every
pointer-aligned slot of the image, keeps the slots whose value is the address of
a known export, and groups nearby hits into runs: two hits belong to the same run
when at most ``max_gap`` slots separate them.

With a ``tracer`` (see :mod:`.trampoline`), slots that hold the address of a
redirection stub instead of the export are resolved too: the unresolved slots
inside runs, the slots next to runs, the slots of ``seed_ranges`` (normally the
IAT data directory) and the slots whose value lies in ``trace_ranges``
(normally memory that belongs to no module).

When an address is exported by several modules (typically because of
forwarders), the candidate whose module matches the adjacent slots is chosen,
then the module with the most unambiguous slots in the run, then the first
candidate in a fixed order: public modules before implementation hosts such as
kernelbase or ntdll (:data:`.exports.IMPLEMENTATION_HOSTS`), modules that reach
the address through a forwarder before the module that implements it, then by
name.  Results never depend on dictionary order.
"""

from __future__ import annotations

import array
import bisect
import sys
from dataclasses import dataclass
from typing import Callable, Mapping, Optional, Sequence, Union

from .byte_reader import Buffer
from .constants import MAX_IAT_GAP, MAX_IMAGE_SIZE, MAX_IMPORT_ENTRIES, MAX_MIN_RUN
from .errors import Cancelled, ParseError, ScanError
from .exports import IMPLEMENTATION_HOSTS, ExportIndex, module_key
from .models import SOURCE_SCAN, SOURCE_TRACED, IATEntry
from .pe_parser import parse_pe_header
from .util import is_uint

__all__ = [
    "MAX_SCAN_MATCHES",
    "MAX_TRACE_CANDIDATES",
    "IATEntry",
    "IATRun",
    "IATScanResult",
    "build_export_lookup",
    "find_iat_runs",
    "scan_iat",
]

Candidate = tuple[str, str]
ProgressCallback = Callable[[int, int], None]
CancelCallback = Callable[[], bool]
Tracer = Callable[[int], Optional[int]]
ExportsInput = Union[Mapping[str, Mapping[int, str]], ExportIndex]

MAX_SCAN_MATCHES = 4 * MAX_IMPORT_ENTRIES
"""More matching slots than this means the input is not a plausible image."""
MAX_TRACE_CANDIDATES = 0x4000
"""At most this many distinct slot values are traced from ``trace_ranges``."""
_CHUNK_SLOTS = 1 << 16
_SEED_POLL = 1024
"""Seed slots traced between two cancellation checks."""


@dataclass(frozen=True)
class IATRun:
    """Consecutive IAT hits: ``[start_rva, end_rva)`` covers the first to the last
    resolved slot.  ``unresolved`` lists ``(rva, value)`` of non-zero slots inside
    the run that match no export (hooked or redirected imports, for example) and
    ``traced`` lists ``(rva, stub address, export address)`` of the slots that
    were resolved by following a stub."""

    start_rva: int
    end_rva: int
    entries: tuple[IATEntry, ...]
    unresolved: tuple[tuple[int, int], ...] = ()
    traced: tuple[tuple[int, int, int], ...] = ()

    @property
    def modules(self) -> list[str]:
        """Distinct modules in slot order."""
        seen: list[str] = []
        for entry in self.entries:
            if entry.module not in seen:
                seen.append(entry.module)
        return seen


@dataclass(frozen=True)
class IATScanResult:
    pointer_size: int
    image_base: int
    runs: tuple[IATRun, ...]
    traced_attempts: int = 0
    trace_limited: bool = False

    @property
    def entries(self) -> list[IATEntry]:
        return [entry for run in self.runs for entry in run.entries]

    @property
    def unresolved(self) -> list[tuple[int, int]]:
        return [slot for run in self.runs for slot in run.unresolved]

    @property
    def traced(self) -> list[tuple[int, int, int]]:
        return [slot for run in self.runs for slot in run.traced]


def _ranker(forwarded: Mapping[str, frozenset[int]]) -> Callable[[int, Candidate], tuple]:
    def rank(address: int, candidate: Candidate) -> tuple:
        module, name = candidate
        host = module_key(module) in IMPLEMENTATION_HOSTS
        via_forwarder = address in forwarded.get(module, ())
        return (host, not via_forwarder, module.lower(), module, name)

    return rank


def _unpack_exports(
    module_exports: ExportsInput,
    forwarded: Optional[Mapping[str, frozenset[int]]],
    hints: Optional[Mapping[str, Mapping[str, int]]],
) -> tuple[Mapping[str, Mapping[int, str]], Mapping[str, frozenset[int]], Mapping[str, Mapping[str, int]]]:
    if isinstance(module_exports, ExportIndex):
        return (
            module_exports.exports,
            module_exports.forwarded if forwarded is None else forwarded,
            module_exports.hints if hints is None else hints,
        )
    if not isinstance(module_exports, Mapping):
        raise ScanError("module_exports must be a mapping of module name to {address: name}")
    return module_exports, forwarded or {}, hints or {}


def build_export_lookup(
    module_exports: ExportsInput,
    *,
    pointer_size: int = 8,
    exclude: tuple[int, int] = (0, 0),
    forwarded: Optional[Mapping[str, frozenset[int]]] = None,
) -> dict[int, tuple[Candidate, ...]]:
    """``address -> ((module, name), ...)`` sorted in a fixed order (see the
    module docstring; ``forwarded`` lists, per module, the addresses it exports
    through a forwarder).

    Entries with a non-``str`` or empty module or name, or an address that is not
    a positive integer representable in ``pointer_size`` bytes, are ignored, as
    are addresses inside ``exclude`` (``[start, end)``, normally the scanned
    image itself).
    """
    exports, forwarded_map, _ = _unpack_exports(module_exports, forwarded, None)
    limit = (1 << (8 * pointer_size)) - 1
    low, high = exclude
    found: dict[int, set[Candidate]] = {}
    for module, table in exports.items():
        if not isinstance(module, str) or not module.strip() or not isinstance(table, Mapping):
            continue
        for address, name in table.items():
            if not isinstance(address, int) or isinstance(address, bool) or not isinstance(name, str) or not name:
                continue
            if address <= 0 or address > limit or low <= address < high:
                continue
            found.setdefault(address, set()).add((module, name))
    rank = _ranker(forwarded_map)
    return {
        address: tuple(sorted(candidates, key=lambda candidate, at=address: rank(at, candidate)))
        for address, candidates in found.items()
    }


def _as_bytes(data: object) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"expected bytes, bytearray or memoryview, not {type(data).__name__}")


def _check_int(value: object, name: str, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise ScanError(f"{name} must be an integer between {low} and {high}")
    return value


def _pointer_size(blob: bytes, pointer_size: Optional[int], image_base: int, module_exports: Mapping) -> int:
    if pointer_size is not None:
        if pointer_size not in (4, 8) or isinstance(pointer_size, bool):
            raise ScanError("pointer_size must be 4 or 8")
        return pointer_size
    try:
        return parse_pe_header(blob).pointer_size
    except ParseError:
        pass
    if image_base > 0xFFFFFFFF:
        return 8
    for exports in module_exports.values():
        if isinstance(exports, Mapping) and any(
            isinstance(address, int) and address > 0xFFFFFFFF for address in exports
        ):
            return 8
    return 4


def _check_pairs(ranges: Optional[Sequence[tuple[int, int]]], what: str) -> list[tuple[int, int]]:
    if ranges is None:
        return []
    raw = []
    for item in ranges:
        if (
            not isinstance(item, (tuple, list))
            or len(item) != 2
            or not all(isinstance(value, int) and not isinstance(value, bool) for value in item)
        ):
            raise ScanError(f"{what} must be (start, end) integer pairs")
        raw.append((item[0], item[1]))
    return raw


def _normalize_ranges(
    ranges: Optional[Sequence[tuple[int, int]]], size: int, pointer_size: int
) -> list[tuple[int, int]]:
    raw = [(0, size)] if ranges is None else _check_pairs(ranges, "ranges")
    clipped = sorted((max(0, start), min(size, end)) for start, end in raw if min(size, end) > max(0, start))
    merged: list[list[int]] = []
    for start, end in clipped:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    spans = []
    for start, end in merged:
        first = -(-start // pointer_size) * pointer_size
        last = end // pointer_size * pointer_size
        if last > first:
            spans.append((first, last))
    return spans


def _array_typecode(pointer_size: int) -> str:
    if pointer_size == 8:
        return "Q"
    for code in ("I", "L"):
        if array.array(code).itemsize == 4:
            return code
    raise ScanError("this platform has no 32-bit array type")  # pragma: no cover


class _ValueRanges:
    """Sorted, merged ``[start, end)`` address ranges with a fast membership test."""

    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        merged: list[list[int]] = []
        for start, end in sorted((start, end) for start, end in ranges if end > start):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        self.starts = [start for start, _ in merged]
        self.ends = [end for _, end in merged]
        self.low = self.starts[0] if merged else 0
        self.high = self.ends[-1] if merged else 0

    def __bool__(self) -> bool:
        return bool(self.starts)

    def __contains__(self, value: int) -> bool:
        if not self.low <= value < self.high:
            return False
        index = bisect.bisect_right(self.starts, value) - 1
        return index >= 0 and value < self.ends[index]


def _find_matches(
    blob: bytes,
    spans: list[tuple[int, int]],
    lookup: dict[int, tuple[Candidate, ...]],
    pointer_size: int,
    progress: Optional[ProgressCallback],
    is_cancelled: Optional[CancelCallback],
    value_ranges: Optional[_ValueRanges] = None,
) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int]], bool]:
    """Exact matches and, when ``value_ranges`` is given, the other slots whose
    value lies in it: both as ``(rva, value, span index)``.  The second list
    stops at :data:`MAX_SCAN_MATCHES` slots; the third value says whether it
    was cut short."""
    typecode = _array_typecode(pointer_size)
    swap = sys.byteorder != "little"
    total = sum((end - start) // pointer_size for start, end in spans)
    done = 0
    matches: list[tuple[int, int, int]] = []
    in_ranges: list[tuple[int, int, int]] = []
    truncated = False
    for span_index, (start, end) in enumerate(spans):
        position = start
        while position < end:
            if is_cancelled is not None and is_cancelled():
                raise Cancelled("IAT scan cancelled")
            stop = min(end, position + _CHUNK_SLOTS * pointer_size)
            values = array.array(typecode)
            values.frombytes(blob[position:stop])
            if swap:  # pragma: no cover - big-endian hosts
                values.byteswap()
            hits = [index for index, value in enumerate(values) if value in lookup]
            if len(matches) + len(hits) > MAX_SCAN_MATCHES:
                raise ScanError(
                    f"more than {MAX_SCAN_MATCHES} slots match known exports; restrict the scanned ranges"
                )
            for index in hits:
                matches.append((position + index * pointer_size, values[index], span_index))
            if value_ranges and not truncated:
                low, high = value_ranges.low, value_ranges.high
                for index, value in enumerate(values):
                    if low <= value < high and value not in lookup and value in value_ranges:
                        if len(in_ranges) >= MAX_SCAN_MATCHES:
                            truncated = True  # the rest is not traced (reported as a limited trace)
                            break
                        in_ranges.append((position + index * pointer_size, value, span_index))
            done += (stop - position) // pointer_size
            if progress is not None:
                progress(done, total)
            position = stop
    return matches, in_ranges, truncated


def _choose(rvas: list[int], candidates: list[tuple[Candidate, ...]], pointer_size: int) -> list[Candidate]:
    count = len(rvas)
    chosen: list[Optional[Candidate]] = [options[0] if len(options) == 1 else None for options in candidates]
    votes: dict[str, int] = {}
    for candidate in chosen:
        if candidate is not None:
            key = candidate[0].lower()
            votes[key] = votes.get(key, 0) + 1
    for index in range(count):
        if chosen[index] is not None:
            continue
        options = candidates[index]
        neighbours: list[Optional[Candidate]] = []
        if index > 0 and rvas[index - 1] == rvas[index] - pointer_size:
            neighbours.append(chosen[index - 1])
        if index + 1 < count and rvas[index + 1] == rvas[index] + pointer_size:
            neighbours.append(chosen[index + 1])  # None while it is still ambiguous
        preferred = {neighbour[0].lower() for neighbour in neighbours if neighbour is not None}
        matching = [option for option in options if option[0].lower() in preferred]
        # Neighbours that agree decide; when they disagree (one of them may be a
        # hooked slot), the run's unambiguous slots decide between them.
        pool = matching or list(options)
        best = max(votes.get(option[0].lower(), 0) for option in pool)
        chosen[index] = next(option for option in pool if votes.get(option[0].lower(), 0) == best)
    return [candidate for candidate in chosen if candidate is not None]


def _slot(blob: bytes, rva: int, pointer_size: int) -> int:
    return int.from_bytes(blob[rva : rva + pointer_size], "little")


# A hit: (rva, slot value, span index, export address).
_Hit = tuple[int, int, int, int]


def _make_run(
    blob: bytes,
    hits: list[_Hit],
    lookup: dict[int, tuple[Candidate, ...]],
    pointer_size: int,
    hints: Mapping[str, Mapping[str, int]],
) -> IATRun:
    rvas = [hit[0] for hit in hits]
    chosen = _choose(rvas, [lookup[target] for _, _, _, target in hits], pointer_size)
    entries = []
    traced = []
    for (rva, value, _, target), (module, name) in zip(hits, chosen):
        module_hints = hints.get(module)
        hint = module_hints.get(name, 0) if isinstance(module_hints, Mapping) else 0
        hint = hint if is_uint(hint, 16) else 0
        source = SOURCE_SCAN if value == target else SOURCE_TRACED
        entries.append(IATEntry(rva=rva, module=module, name=name, address=value, hint=hint, source=source))
        if source == SOURCE_TRACED:
            traced.append((rva, value, target))
    resolved = set(rvas)
    unresolved = []
    for rva in range(rvas[0] + pointer_size, rvas[-1], pointer_size):
        if rva not in resolved:
            value = _slot(blob, rva, pointer_size)
            if value:
                unresolved.append((rva, value))
    return IATRun(rvas[0], rvas[-1] + pointer_size, tuple(entries), tuple(unresolved), tuple(traced))


class _Tracing:
    """Applies the caller's tracer to slot values, with a per-value cache."""

    def __init__(self, tracer: Tracer, lookup: dict[int, tuple[Candidate, ...]], limit: int) -> None:
        self._tracer = tracer
        self._lookup = lookup
        self._cache: dict[int, Optional[int]] = {}
        self.limit = limit
        self.limited = False

    @property
    def attempts(self) -> int:
        return len(self._cache)

    def resolve(self, value: int, *, bounded: bool = False) -> Optional[int]:
        if value == 0:
            return None
        if value in self._cache:
            return self._cache[value]
        if bounded and len(self._cache) >= self.limit:
            self.limited = True
            return None
        try:
            target = self._tracer(value)
        except (ParseError, ValueError, OverflowError):
            target = None
        if target is not None and target not in self._lookup:
            target = None
        self._cache[value] = target
        return target


def _trace_hits(
    blob: bytes,
    spans: list[tuple[int, int]],
    exact: list[tuple[int, int, int]],
    in_ranges: list[tuple[int, int, int]],
    seeds: list[tuple[int, int]],
    tracing: _Tracing,
    pointer_size: int,
    max_gap: int,
    is_cancelled: Optional[CancelCallback],
) -> list[_Hit]:
    hits: dict[int, _Hit] = {rva: (rva, value, span, value) for rva, value, span in exact}

    def span_of(rva: int) -> int:
        for index, (start, end) in enumerate(spans):
            if start <= rva and rva + pointer_size <= end:
                return index
        return -1

    def attempt(rva: int, *, bounded: bool = False) -> bool:
        if rva in hits:
            return True
        span = span_of(rva)
        if span < 0:
            return False
        value = _slot(blob, rva, pointer_size)
        target = tracing.resolve(value, bounded=bounded)
        if target is None:
            return False
        hits[rva] = (rva, value, span, target)
        if len(hits) > MAX_SCAN_MATCHES:
            raise ScanError(f"more than {MAX_SCAN_MATCHES} slots match known exports; restrict the scanned ranges")
        return True

    # The seed ranges (normally the IAT data directory) are traced slot by slot,
    # up to a budget: a directory that spans the whole image must not trace
    # every value in it.
    budget = 2 * MAX_IMPORT_ENTRIES
    seeded = 0
    for start, end in seeds:
        for rva in range(-(-start // pointer_size) * pointer_size, end - pointer_size + 1, pointer_size):
            if seeded >= budget:
                break
            seeded += 1
            if is_cancelled is not None and seeded % _SEED_POLL == 0 and is_cancelled():
                raise Cancelled("IAT scan cancelled")
            attempt(rva)
    for rva, _value, _span in in_ranges:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("IAT scan cancelled")
        attempt(rva, bounded=True)
    # Inside and next to clusters of hits: every hit (old or new) is extended
    # once in each direction, across at most max_gap + 1 slots that fail.
    pending = sorted(hits, reverse=True)
    while pending:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("IAT scan cancelled")
        origin = pending.pop()
        for step in (-pointer_size, pointer_size):
            probe = origin + step
            misses = 0
            while misses <= max_gap and probe >= 0 and probe + pointer_size <= len(blob) and probe not in hits:
                if attempt(probe):
                    pending.append(probe)
                    break
                misses += 1
                probe += step
    return sorted(hits.values())


def find_iat_runs(
    data: Buffer,
    module_exports: ExportsInput,
    image_base: int,
    *,
    pointer_size: Optional[int] = None,
    ranges: Optional[Sequence[tuple[int, int]]] = None,
    max_gap: int = 1,
    min_run: int = 1,
    progress: Optional[ProgressCallback] = None,
    is_cancelled: Optional[CancelCallback] = None,
    forwarded: Optional[Mapping[str, frozenset[int]]] = None,
    hints: Optional[Mapping[str, Mapping[str, int]]] = None,
    tracer: Optional[Tracer] = None,
    seed_ranges: Optional[Sequence[tuple[int, int]]] = None,
    trace_ranges: Optional[Sequence[tuple[int, int]]] = None,
    trace_limit: int = MAX_TRACE_CANDIDATES,
) -> IATScanResult:
    """Scan ``data`` (a memory image loaded at ``image_base``) for IAT runs.

    ``module_exports`` maps each module name to ``{absolute address: name}``
    (``"#n"`` names are ordinals), or is an :class:`~.exports.ExportIndex`
    (which also supplies ``forwarded`` and ``hints``); addresses inside the
    scanned image are ignored.  ``pointer_size`` defaults to the image's own
    header (PE32 or PE32+), falling back to the size the addresses need.
    ``ranges`` limits the scan to ``(start_rva, end_rva)`` pairs.  Runs with
    fewer than ``min_run`` resolved slots are dropped.

    ``tracer(value)`` returns the export address a slot value leads to through
    redirection stubs, or None; it is tried on the slots described in the
    module docstring.  ``seed_ranges`` are RVA ranges (at most twice
    ``MAX_IMPORT_ENTRIES`` of their slots are traced), ``trace_ranges``
    absolute address ranges; at most ``trace_limit`` distinct values from
    ``trace_ranges`` are traced, from at most :data:`MAX_SCAN_MATCHES` slots
    (``trace_limited`` says when either limit cut the tracing short).

    ``progress(done, total)`` is called after every chunk and ``is_cancelled()``
    before it; a true result raises :class:`Cancelled`.
    """
    blob = _as_bytes(data)
    if len(blob) > MAX_IMAGE_SIZE:
        raise ScanError(f"the image is {len(blob):#x} bytes; the limit is {MAX_IMAGE_SIZE:#x}")
    _check_int(image_base, "image_base", 0, (1 << 64) - 1)
    _check_int(max_gap, "max_gap", 0, MAX_IAT_GAP)
    _check_int(min_run, "min_run", 1, MAX_MIN_RUN)
    _check_int(trace_limit, "trace_limit", 0, 1 << 24)
    if tracer is not None and not callable(tracer):
        raise ScanError("tracer must be callable")
    exports, forwarded_map, hint_map = _unpack_exports(module_exports, forwarded, hints)
    size = _pointer_size(blob, pointer_size, image_base, exports)
    lookup = build_export_lookup(
        exports, pointer_size=size, exclude=(image_base, image_base + len(blob)), forwarded=forwarded_map
    )
    spans = _normalize_ranges(ranges, len(blob), size)
    seeds = [
        (max(start, 0), min(end, len(blob))) for start, end in _check_pairs(seed_ranges, "seed_ranges") if end > start
    ]
    value_ranges = _ValueRanges(_check_pairs(trace_ranges, "trace_ranges")) if tracer is not None else None
    if not lookup or not spans:
        return IATScanResult(size, image_base, ())
    exact, in_ranges, ranges_truncated = _find_matches(blob, spans, lookup, size, progress, is_cancelled, value_ranges)
    tracing: Optional[_Tracing] = None
    if tracer is not None:
        tracing = _Tracing(tracer, lookup, trace_limit)
        hits = _trace_hits(blob, spans, exact, in_ranges, seeds, tracing, size, max_gap, is_cancelled)
        if len(hits) > MAX_SCAN_MATCHES:
            raise ScanError(f"more than {MAX_SCAN_MATCHES} slots match known exports; restrict the scanned ranges")
    else:
        hits = [(rva, value, span, value) for rva, value, span in exact]

    runs: list[IATRun] = []
    current: list[_Hit] = []
    current_span = -1
    for hit in hits:
        rva, _value, span, _target = hit
        if current and span == current_span and (rva - current[-1][0]) // size - 1 <= max_gap:
            current.append(hit)
            continue
        if len(current) >= min_run:
            runs.append(_make_run(blob, current, lookup, size, hint_map))
        current = [hit]
        current_span = span
    if current and len(current) >= min_run:
        runs.append(_make_run(blob, current, lookup, size, hint_map))
    return IATScanResult(
        size,
        image_base,
        tuple(runs),
        traced_attempts=tracing.attempts if tracing is not None else 0,
        trace_limited=(tracing.limited or ranges_truncated) if tracing is not None else False,
    )


def scan_iat(
    data: Buffer,
    module_exports: ExportsInput,
    image_base: int,
    *,
    pointer_size: Optional[int] = None,
    ranges: Optional[Sequence[tuple[int, int]]] = None,
    max_gap: int = 1,
    min_run: int = 1,
    progress: Optional[ProgressCallback] = None,
    is_cancelled: Optional[CancelCallback] = None,
) -> list[IATEntry]:
    """IAT slots of ``data`` sorted by RVA; see :func:`find_iat_runs`."""
    result = find_iat_runs(
        data,
        module_exports,
        image_base,
        pointer_size=pointer_size,
        ranges=ranges,
        max_gap=max_gap,
        min_run=min_run,
        progress=progress,
        is_cancelled=is_cancelled,
    )
    return result.entries
