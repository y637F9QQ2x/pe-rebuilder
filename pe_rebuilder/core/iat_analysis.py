"""Decide which IAT slots go into the rebuilt import directory.

:func:`analyze_iat` combines several sources of evidence:

1. the value scan (:func:`.iat_scan.find_iat_runs`), with redirection stubs
   traced (:mod:`.trampoline`);
2. the import directory still present in the memory image
   (:func:`.directories.read_import_directory`), which names the function of
   every slot it describes - it wins over the scan for those slots, unless
   most of a descriptor contradicts the scan (a decoy);
3. the delay-load directory: its slots are either left delay-loaded (bound
   slots are reset to their delay-load thunks) or imported normally;
4. an optional override file (:mod:`.overrides`).

Isolated hits - a run with one slot, outside the IAT data directory and the
import directory - are often a global variable that holds a function pointer
rather than an import, so they are only accepted when code reads them
(``call [slot]``, ``jmp [slot]``, ``mov reg, [slot]``).  A slot in a code
section other than the one holding most slots is rejected, because the loader
could only fill it if that code section were made writable.  Every rejected
candidate is reported with its reason.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence, Union

from .byte_reader import Buffer
from .code_refs import find_delay_thunks, find_slot_references
from .constants import DIR_IAT, SCN_MEM_EXECUTE, SCN_MEM_WRITE
from .directories import DelayDescriptor, DirectoryImports, read_delay_directory, read_import_directory, slot_value
from .errors import BuildError, Cancelled, ScanError
from .exports import ExportIndex
from .geometry import slot_section_finder
from .iat_scan import IATScanResult, find_iat_runs
from .models import SOURCE_OVERRIDE, SOURCE_TRACED, IATEntry, encode_dll_name, encode_function_name, parse_ordinal_name
from .overrides import MODE_REPLACE, ImportOverrides
from .pe_parser import PEHeader
from .trampoline import DEFAULT_TRACE_HOPS, MAX_TRACE_HOPS, MemoryReader, image_reader, trace_stub
from .util import is_power_of_two

__all__ = [
    "DELAY_IMPORT",
    "DELAY_KEEP",
    "AnalysisOptions",
    "DelayOutcome",
    "Disagreement",
    "IATAnalysis",
    "RejectedSlot",
    "analyze_iat",
]

DELAY_KEEP = "keep"
"""Leave delay-loaded DLLs delay-loaded (reset bound slots to their thunks)."""
DELAY_IMPORT = "import"
"""Import the functions of delay-loaded DLLs like normal imports."""

ProgressCallback = Callable[[int, int], None]
CancelCallback = Callable[[], bool]
ExportsInput = Union[Mapping[str, Mapping[int, str]], ExportIndex, None]


@dataclass(frozen=True)
class AnalysisOptions:
    """Choices for :func:`analyze_iat`.

    * ``max_gap`` / ``min_run``: run grouping (see :func:`.iat_scan.find_iat_runs`).
    * ``use_import_directory``: use the import directory found in memory.
    * ``trace_stubs`` / ``trace_hops``: follow redirection stubs.
    * ``require_code_refs``: accept isolated hits only when code reads them.
    * ``delay_imports``: :data:`DELAY_KEEP` or :data:`DELAY_IMPORT`.
    * ``ranges``: RVA ranges to limit the analysis to (a manual IAT
      selection); hits inside them are trusted.
    """

    max_gap: int = 1
    min_run: int = 1
    use_import_directory: bool = True
    trace_stubs: bool = True
    trace_hops: int = DEFAULT_TRACE_HOPS
    require_code_refs: bool = True
    delay_imports: str = DELAY_KEEP
    ranges: Optional[tuple[tuple[int, int], ...]] = None


@dataclass(frozen=True)
class RejectedSlot:
    """A candidate slot that was not imported, and why."""

    rva: int
    value: int
    module: str
    name: str
    reason: str

    @property
    def display_name(self) -> str:
        return f"{self.module}!{self.name}" if self.module else "?"


@dataclass(frozen=True)
class Disagreement:
    """A slot whose value is the address of another function than the one the
    import directory names (a hook, a shim or API redirection)."""

    rva: int
    directory: str
    scan: str
    value: int


@dataclass(frozen=True)
class DelayOutcome:
    """What happened to one delay-load descriptor: ``action`` is ``"delayed"``
    (it stays delay-loaded) or ``"imported"``."""

    module: str
    iat_rva: int
    slots: int
    bound: int
    action: str
    detail: str


@dataclass(frozen=True)
class IATAnalysis:
    """Result of :func:`analyze_iat`: ``entries`` are the slots to import."""

    image_base: int
    pointer_size: int
    scan: IATScanResult
    entries: tuple[IATEntry, ...] = ()
    unresolved: tuple[tuple[int, int], ...] = ()
    rejected: tuple[RejectedSlot, ...] = ()
    disagreements: tuple[Disagreement, ...] = ()
    directory: DirectoryImports = field(default_factory=DirectoryImports)
    directory_used: tuple[str, ...] = ()
    directory_ignored: tuple[str, ...] = ()
    delay: tuple[DelayOutcome, ...] = ()
    delay_ranges: tuple[tuple[int, int], ...] = ()
    patches: tuple[tuple[int, bytes], ...] = ()
    notes: tuple[str, ...] = ()
    iat_directory: tuple[int, int] = (0, 0)
    ranges: tuple[tuple[int, int], ...] = ()
    overrides_applied: int = 0
    export_modules: int = 0
    export_count: int = 0
    inputs: tuple[tuple[str, str], ...] = ()

    @property
    def runs(self):
        return self.scan.runs

    @property
    def traced(self) -> list[IATEntry]:
        return [entry for entry in self.entries if entry.source == SOURCE_TRACED]

    @classmethod
    def from_scan(cls, scan: IATScanResult) -> IATAnalysis:
        """The analysis that a bare scan amounts to (every hit accepted)."""
        return cls(
            image_base=scan.image_base,
            pointer_size=scan.pointer_size,
            scan=scan,
            entries=tuple(scan.entries),
            unresolved=tuple(scan.unresolved),
        )


def _unpack(module_exports: ExportsInput) -> dict[int, None]:
    """Every export address (as a set-like dict) of ``module_exports``."""
    exports = module_exports.exports if isinstance(module_exports, ExportIndex) else module_exports or {}
    if not isinstance(exports, Mapping):
        raise ScanError("module_exports must be a mapping of module name to {address: name}")
    found: dict[int, None] = {}
    for table in exports.values():
        if isinstance(table, Mapping):
            for address in table:
                if isinstance(address, int) and not isinstance(address, bool) and address > 0:
                    found[address] = None
    return found


def _hint(module_exports: ExportsInput, module: str, name: str) -> int:
    """The hint of ``module!name`` when the export index knows it, else 0."""
    if not isinstance(module_exports, ExportIndex):
        return 0
    wanted = module.lower()
    for known, hints in module_exports.hints.items():
        if known.lower() == wanted:
            value = hints.get(name, 0)
            return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFF else 0
    return 0


def _names_by_address(module_exports: ExportsInput) -> dict[int, set[str]]:
    exports = module_exports.exports if isinstance(module_exports, ExportIndex) else module_exports or {}
    names: dict[int, set[str]] = {}
    for table in exports.values():
        if isinstance(table, Mapping):
            for address, name in table.items():
                if isinstance(address, int) and isinstance(name, str):
                    names.setdefault(address, set()).add(name)
    if isinstance(module_exports, ExportIndex):
        # Every name and ordinal of an address, not only the preferred one: the
        # import directory may name a function by an alias or by its ordinal.
        for table in module_exports.aliases.values():
            for address, labels in table.items():
                names.setdefault(address, set()).update(labels)
    return names


def _export_counts(module_exports: ExportsInput) -> tuple[int, int]:
    exports = module_exports.exports if isinstance(module_exports, ExportIndex) else module_exports or {}
    modules = sum(1 for table in exports.values() if isinstance(table, Mapping) and table)
    count = sum(len(table) for table in exports.values() if isinstance(table, Mapping))
    return modules, count


def _clip(ranges: Optional[Sequence[tuple[int, int]]], size: int) -> Optional[list[tuple[int, int]]]:
    if ranges is None:
        return None
    clipped = []
    for item in ranges:
        if (
            not isinstance(item, (tuple, list))
            or len(item) != 2
            or not all(isinstance(value, int) and not isinstance(value, bool) for value in item)
        ):
            raise ScanError("ranges must be (start_rva, end_rva) integer pairs")
        start, end = max(0, item[0]), min(size, item[1])
        if end > start:
            clipped.append((start, end))
    return sorted(clipped)


def _make_tracer(
    blob: bytes,
    image_base: int,
    targets: Mapping[int, None],
    pointer_size: int,
    hops: int,
    memory_reader: Optional[MemoryReader],
) -> Callable[[int], Optional[int]]:
    """``tracer(value)``: the export a slot value leads to through stubs."""
    low, high = image_base, image_base + len(blob)
    reader = image_reader(blob, image_base, memory_reader)

    def is_export(address: int) -> bool:
        return address in targets and not low <= address < high

    def tracer(value: int) -> Optional[int]:
        found = trace_stub(reader, value, is_export, pointer_size, max_hops=hops)
        return found[0] if found else None

    return tracer


def _valid_names(entry: IATEntry) -> bool:
    try:
        encode_dll_name(entry.module)
        if parse_ordinal_name(entry.name) is None:
            encode_function_name(entry.name)
    except BuildError:
        return False
    return True


def _placement(
    accepted: dict[int, IATEntry], header: PEHeader, image_length: int, pointer_size: int
) -> tuple[dict[int, IATEntry], list[RejectedSlot]]:
    """Drop slots the loader could not fill: misaligned, outside the image or
    every section, invalid names, or in a code section other than the one
    holding most slots (which would have to be made writable)."""
    alignment = header.section_alignment if is_power_of_two(header.section_alignment) else 0x1000
    rejected: list[RejectedSlot] = []
    placed: dict[int, tuple[IATEntry, int]] = {}
    section_of = slot_section_finder(header.sections, alignment, pointer_size)
    for rva in sorted(accepted):
        entry = accepted[rva]
        reason = ""
        index = -1
        if rva <= 0 or rva % pointer_size or rva + pointer_size > image_length:
            reason = "the slot is misaligned or outside the image"
        elif not _valid_names(entry):
            reason = "the module or function name cannot be written to an import directory"
        else:
            index = section_of(rva)
            if index < 0:
                reason = "the slot is not inside a section"
        if reason:
            rejected.append(RejectedSlot(rva, entry.address, entry.module, entry.name, reason))
        else:
            placed[rva] = (entry, index)
    counts: dict[int, int] = {}
    for _, index in placed.values():
        counts[index] = counts.get(index, 0) + 1
    primary = max(sorted(counts), key=lambda position: counts[position]) if counts else -1
    result: dict[int, IATEntry] = {}
    for rva, (entry, index) in placed.items():
        section = header.sections[index]
        flags = section.characteristics
        if index != primary and flags & SCN_MEM_EXECUTE and not flags & SCN_MEM_WRITE:
            rejected.append(
                RejectedSlot(
                    rva,
                    entry.address,
                    entry.module,
                    entry.name,
                    f"the slot lies in code section {section.name!r}; the loader could only fill it if that "
                    "section were made writable",
                )
            )
            continue
        result[rva] = entry
    return result, rejected


def _delay(
    blob: bytes,
    header: PEHeader,
    image_base: int,
    descriptors: Sequence[DelayDescriptor],
    mode: str,
    notes: list[str],
    is_cancelled: Optional[CancelCallback] = None,
) -> tuple[list[DelayOutcome], list[tuple[int, bytes]], list[IATEntry]]:
    size = header.pointer_size
    end = image_base + len(blob)
    fmt = "<Q" if size == 8 else "<I"
    plans = []
    missing_slots: list[int] = []

    def poll() -> None:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("IAT analysis cancelled")

    for descriptor in descriptors:
        poll()
        slots = descriptor.slots  # a new list per access: build it once per descriptor
        values = [slot_value(blob, rva, size) or 0 for rva in slots]
        bound = [index for index, value in enumerate(values) if value and not image_base <= value < end]
        thunks: dict[int, int] = {}
        if mode == DELAY_KEEP and bound and descriptor.unload_iat_rva:
            for index in bound:
                original = slot_value(blob, descriptor.unload_iat_rva + index * size, size) or 0
                if image_base <= original < end:
                    thunks[index] = original
        missing_slots += [slots[index] for index in bound if index not in thunks]
        plans.append((descriptor, values, bound, thunks))
    found = (
        find_delay_thunks(blob, header, image_base, missing_slots, is_cancelled=is_cancelled)
        if mode == DELAY_KEEP and missing_slots
        else {}
    )

    outcomes: list[DelayOutcome] = []
    patches: list[tuple[int, bytes]] = []
    entries: list[IATEntry] = []
    for descriptor, values, bound, thunks in plans:
        poll()
        slots = descriptor.slots
        if mode == DELAY_KEEP:
            for index in bound:
                if index not in thunks and slots[index] in found:
                    thunks[index] = image_base + found[slots[index]]
        imported = [
            IATEntry(entry.rva, entry.module, entry.name, address=value, hint=entry.hint, source=entry.source)
            for entry, value in zip(descriptor.entries(), values)
        ]
        if mode == DELAY_IMPORT:
            entries += imported
            outcomes.append(
                DelayOutcome(descriptor.module, descriptor.iat_rva, len(slots), len(bound), "imported", "imported normally")
            )
        elif not bound:
            outcomes.append(
                DelayOutcome(descriptor.module, descriptor.iat_rva, len(slots), 0, "delayed", "not bound yet; left as it is")
            )
        elif len(thunks) == len(bound):
            patches += [(slots[index], struct.pack(fmt, thunks[index])) for index in bound]
            if descriptor.module_handle_rva:
                patches.append((descriptor.module_handle_rva, bytes(size)))
            outcomes.append(
                DelayOutcome(
                    descriptor.module,
                    descriptor.iat_rva,
                    len(slots),
                    len(bound),
                    "delayed",
                    f"{len(bound)} bound slot(s) reset to their delay-load thunks",
                )
            )
        else:
            entries += imported
            lost = len(bound) - len(thunks)
            outcomes.append(
                DelayOutcome(
                    descriptor.module,
                    descriptor.iat_rva,
                    len(slots),
                    len(bound),
                    "imported",
                    f"{lost} bound slot(s) have no delay-load thunk to reset them to",
                )
            )
            notes.append(
                f"the delay-loaded {descriptor.module} is imported normally: {lost} of its bound slots have no "
                "delay-load thunk to reset them to"
            )
    return outcomes, patches, entries


def analyze_iat(
    image: Buffer,
    header: PEHeader,
    module_exports: ExportsInput,
    image_base: int,
    *,
    options: Optional[AnalysisOptions] = None,
    memory_reader: Optional[MemoryReader] = None,
    private_ranges: Optional[Sequence[tuple[int, int]]] = None,
    overrides: Optional[ImportOverrides] = None,
    progress: Optional[ProgressCallback] = None,
    is_cancelled: Optional[CancelCallback] = None,
) -> IATAnalysis:
    """Decide the imports of the memory image ``image`` loaded at ``image_base``.

    * ``module_exports``: exports of the other modules (a mapping or an
      :class:`~.exports.ExportIndex`); None or empty when unknown, in which
      case only the import and delay-load directories are used.
    * ``memory_reader(address, size)``: reads process memory outside the image
      for stub tracing (the image itself is always readable).
    * ``private_ranges``: absolute address ranges of memory that belongs to no
      module; slots pointing there are traced.
    * ``overrides``: hand-made corrections, applied last.

    The returned ``patches`` (delay-load slots reset to their thunks) must be
    written into the image before it is converted to a file.
    """
    opts = options if options is not None else AnalysisOptions()
    if not isinstance(opts, AnalysisOptions):
        raise ScanError("options must be an AnalysisOptions instance")
    if opts.delay_imports not in (DELAY_KEEP, DELAY_IMPORT):
        raise ScanError(f"delay_imports must be {DELAY_KEEP!r} or {DELAY_IMPORT!r}")
    if not isinstance(opts.trace_hops, int) or not 1 <= opts.trace_hops <= MAX_TRACE_HOPS:
        raise ScanError(f"trace_hops must be between 1 and {MAX_TRACE_HOPS}")
    blob = bytes(image)
    size = header.pointer_size
    if (
        isinstance(image_base, bool)
        or not isinstance(image_base, int)
        or image_base < 0
        or image_base + len(blob) > 1 << (8 * size)
    ):
        raise ScanError(f"image base {image_base!r} does not fit a {'PE32+' if size == 8 else 'PE32'} image")
    notes: list[str] = []
    user_ranges = _clip(opts.ranges, len(blob))

    def in_scope(rva: int) -> bool:
        return user_ranges is None or any(start <= rva and rva + size <= end for start, end in user_ranges)

    iat = header.directory(DIR_IAT)
    iat_range = (iat.rva, iat.rva + iat.size) if iat.is_present and iat.rva + iat.size <= len(blob) else (0, 0)
    directory = read_import_directory(blob, header) if opts.use_import_directory else DirectoryImports()
    delays, delay_problems = read_delay_directory(blob, header, image_base)
    delays = tuple(descriptor for descriptor in delays if in_scope(descriptor.iat_rva))
    delay_slots = {rva for descriptor in delays for rva in descriptor.slots}

    targets = _unpack(module_exports)
    export_modules, export_count = _export_counts(module_exports)
    if targets:
        tracer = (
            _make_tracer(blob, image_base, targets, size, opts.trace_hops, memory_reader) if opts.trace_stubs else None
        )
        section_ranges = [(section.vaddr, section.vaddr + section.virtual_extent) for section in header.sections]
        scan = find_iat_runs(
            blob,
            module_exports if module_exports is not None else {},
            image_base,
            pointer_size=size,
            ranges=user_ranges if user_ranges is not None else section_ranges,
            max_gap=opts.max_gap,
            min_run=opts.min_run,
            progress=progress,
            is_cancelled=is_cancelled,
            tracer=tracer,
            seed_ranges=[iat_range] if tracer is not None and iat_range[1] > iat_range[0] else None,
            trace_ranges=private_ranges if tracer is not None else None,
        )
        if scan.trace_limited:
            notes.append(
                "stub tracing stopped after a limited number of candidate values in memory that belongs to no "
                "module; narrow the scan with Scan IAT in Selection if imports are missing"
            )
    else:
        scan = IATScanResult(size, image_base, ())

    directory_slots = {entry.rva for entry in directory.entries}
    accepted: dict[int, IATEntry] = {}
    rejected: list[RejectedSlot] = []
    isolated: list[IATEntry] = []
    for run in scan.runs:
        run_entries = [entry for entry in run.entries if entry.rva not in delay_slots]
        if not run_entries:
            continue
        trusted = (
            len(run.entries) >= 2
            or user_ranges is not None
            or (run.start_rva < iat_range[1] and iat_range[0] < run.end_rva)
            or any(entry.rva in directory_slots for entry in run_entries)
        )
        if trusted or not opts.require_code_refs:
            accepted.update((entry.rva, entry) for entry in run_entries)
        else:
            isolated += run_entries
    if isolated:
        references = find_slot_references(
            blob, header, image_base, [entry.rva for entry in isolated], is_cancelled=is_cancelled
        )
        for entry in isolated:
            if references.get(entry.rva):
                accepted[entry.rva] = entry
            else:
                rejected.append(
                    RejectedSlot(
                        entry.rva,
                        entry.address,
                        entry.module,
                        entry.name,
                        "isolated slot that no call, jmp or mov reads (likely a stored function pointer)",
                    )
                )

    used: list[str] = []
    ignored: list[str] = []
    disagreements: list[Disagreement] = []
    names_at = _names_by_address(module_exports) if directory.descriptors else {}
    target_of = {rva: target for rva, _stub, target in scan.traced}

    def agrees(named: IATEntry, found: IATEntry) -> bool:
        """The slot's address is exported under the name the directory gives
        (by any module: forwarders and API sets rename modules, not functions)."""
        if found.name == named.name:
            return True
        return named.name in names_at.get(target_of.get(found.rva, found.address), ())

    for descriptor in directory.descriptors:
        slots = [entry for entry in descriptor.entries if in_scope(entry.rva) and entry.rva not in delay_slots]
        if not slots:
            continue
        compared = [(entry, accepted[entry.rva]) for entry in slots if entry.rva in accepted]
        conflicts = [(entry, found) for entry, found in compared if not agrees(entry, found)]
        if len(compared) >= 2 and 2 * len(conflicts) > len(compared):
            ignored.append(descriptor.module)
            continue
        used.append(descriptor.module)
        disagreements += [
            Disagreement(entry.rva, entry.display_name, found.display_name, found.address) for entry, found in conflicts
        ]
        for entry in slots:
            accepted[entry.rva] = entry
    if ignored:
        notes.append(
            f"the in-memory import descriptor(s) of {', '.join(ignored)} were ignored: most of their slots hold "
            "the addresses of other functions"
        )
    if disagreements:
        notes.append(
            f"{len(disagreements)} slot(s) hold the address of another function than the in-memory import "
            "directory names (hooks or redirection); the import directory was followed"
        )
    if directory.problems:
        notes.append(
            f"{len(directory.problems)} problem(s) in the in-memory import directory: {directory.problems[0]}"
        )
    if delay_problems:
        notes.append(f"{len(delay_problems)} problem(s) in the delay-load directory: {delay_problems[0]}")
    accepted_rvas = set(accepted)
    rejected = [slot for slot in rejected if slot.rva not in accepted_rvas]

    delay_outcomes, patches, delay_entries = _delay(
        blob, header, image_base, delays, opts.delay_imports, notes, is_cancelled
    )
    for entry in delay_entries:
        accepted[entry.rva] = entry

    applied = 0
    if overrides is not None:
        if overrides.mode == MODE_REPLACE:
            accepted = {}
        for rva in sorted(overrides.slots):
            value = overrides.slots[rva]
            current = slot_value(blob, rva, size) or 0
            applied += 1
            if value is None:
                removed = accepted.pop(rva, None)
                rejected.append(
                    RejectedSlot(
                        rva,
                        current,
                        removed.module if removed else "",
                        removed.name if removed else "",
                        "dropped by the import override file",
                    )
                )
            else:
                module, name = value
                hint = _hint(module_exports, module, name)
                accepted[rva] = IATEntry(rva, module, name, address=current, hint=hint, source=SOURCE_OVERRIDE)

    final, misplaced = _placement(accepted, header, len(blob), size)
    rejected = [slot for slot in rejected if slot.rva not in final] + misplaced
    if misplaced:
        notes.append(f"{len(misplaced)} slot(s) could not be imported where they are; see the rejected slots")
    unresolved = tuple(
        (rva, value)
        for rva, value in scan.unresolved
        if rva not in final and rva not in delay_slots and in_scope(rva)
    )
    if unresolved:
        notes.append(
            f"{len(unresolved)} slot(s) inside IAT runs hold addresses that match no export and were not imported"
        )
    return IATAnalysis(
        image_base=image_base,
        pointer_size=size,
        scan=scan,
        entries=tuple(final[rva] for rva in sorted(final)),
        unresolved=unresolved,
        rejected=tuple(sorted(rejected, key=lambda slot: slot.rva)),
        disagreements=tuple(disagreements),
        directory=directory,
        directory_used=tuple(used),
        directory_ignored=tuple(ignored),
        delay=tuple(delay_outcomes),
        delay_ranges=tuple((descriptor.iat_rva, descriptor.end_rva) for descriptor in delays),
        patches=tuple(patches),
        notes=tuple(notes),
        iat_directory=iat_range,
        ranges=tuple(user_ranges or ()),
        overrides_applied=applied,
        export_modules=export_modules,
        export_count=export_count,
    )
