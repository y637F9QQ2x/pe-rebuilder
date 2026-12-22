"""Rebuild a loadable PE file from the memory image of a module.

:func:`rebuild_pe` chains the core steps:

1. parse (and optionally repair) the headers, filling data directories a packer
   wiped in memory from the headers on disk when they are given,
2. check the run-time state the image carries: base relocations
   (:func:`.fixups.analyze_relocations`), TLS callbacks, the security cookie and
   the Control Flow Guard pointers of the load config,
3. decide the imports (:func:`.iat_analysis.analyze_iat`: IAT scan, stub
   tracing, the in-memory import and delay-load directories, overrides), or,
   when imports are not rebuilt, put the import directory's lookup values back
   into the IAT,
4. cut the sections out of the memory image (:func:`.layout.unmap_sections`),
5. build a new import section (:func:`.import_builder.build_import_table`),
6. assemble the file (:func:`.writer.write_pe`), append the original file's
   overlay, and
7. parse the result back and check that its imports are the ones built.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from typing import Callable, Mapping, Optional, Sequence, Union

from .byte_reader import Buffer
from .code_refs import find_nop_stubs
from .constants import (
    DIR_BASERELOC,
    DIR_BOUND_IMPORT,
    DIR_COM_DESCRIPTOR,
    DIR_DEBUG,
    DIR_DELAY_IMPORT,
    DIR_EXCEPTION,
    DIR_EXPORT,
    DIR_LOAD_CONFIG,
    DIR_RESOURCE,
    DIR_SECURITY,
    DIR_TLS,
    DIRECTORY_NAMES,
    DLLCHAR_DYNAMIC_BASE,
    FILE_EXECUTABLE_IMAGE,
    FILE_RELOCS_STRIPPED,
    MAX_FILE_ALIGNMENT,
    MAX_IMAGE_SIZE,
    MAX_SECTION_ALIGNMENT,
    MACHINE_AMD64,
    MACHINE_I386,
    MAX_THUNK_RVA,
    MIN_FILE_ALIGNMENT,
    NUMBER_OF_DIRECTORY_ENTRIES,
    OPT_DATA_DIRECTORIES_32,
    OPT_DATA_DIRECTORIES_64,
    ORDINAL_FLAG32,
    ORDINAL_FLAG64,
    PAGE_SIZE,
    PE32_PLUS_MAGIC,
    SCN_CNT_CODE,
    SCN_MEM_EXECUTE,
)
from .directories import read_delay_directory, read_import_directory, slot_value
from .errors import BuildError, Cancelled, LayoutError
from .exports import ExportIndex
from .fixups import (
    LoadConfigReport,
    RelocationReport,
    TlsCallback,
    TlsReport,
    analyze_relocations,
    infer_load_base,
    load_config_patches,
    read_load_config,
    read_tls,
    tls_patches,
)
from .geometry import next_section_rva
from .iat_analysis import DELAY_KEEP, AnalysisOptions, IATAnalysis, _delay, analyze_iat
from .iat_scan import IATScanResult
from .import_builder import ImportTable, build_import_table, parse_imports
from .layout import unmap_sections
from .models import IATEntry
from .overlay import append_overlay
from .overrides import ImportOverrides
from .pe_parser import DataDirectory, PEHeader, Section, parse_pe_header
from .space import RegionSpace
from .trampoline import DEFAULT_TRACE_HOPS, MemoryReader
from .util import is_power_of_two
from .writer import DEFAULT_IMPORT_SECTION_NAME, write_pe

__all__ = [
    "RELOCATIONS_AUTO",
    "RELOCATIONS_KEEP",
    "RELOCATIONS_STRIP",
    "TLS_CLEAR",
    "TLS_CLEAR_OUTSIDE_ENTRY",
    "TLS_KEEP",
    "RebuildOptions",
    "RebuildResult",
    "fill_empty_directories",
    "rebuild_pe",
    "repair_header",
]

ProgressCallback = Callable[[int, int], None]
CancelCallback = Callable[[], bool]
ExportsInput = Union[Mapping[str, Mapping[int, str]], ExportIndex, None]

RELOCATIONS_AUTO = "auto"
"""Strip the relocations when they would stop the file from loading or do not
describe the image; keep them otherwise."""
RELOCATIONS_KEEP = "keep"
RELOCATIONS_STRIP = "strip"
TLS_KEEP = "keep"
TLS_CLEAR_OUTSIDE_ENTRY = "outside-entry-section"
"""Remove the TLS callbacks that are not in the section of the entry point."""
TLS_CLEAR = "clear"

_FILLABLE_DIRECTORIES = (
    DIR_EXPORT,
    DIR_RESOURCE,
    DIR_EXCEPTION,
    DIR_BASERELOC,
    DIR_DEBUG,
    DIR_TLS,
    DIR_LOAD_CONFIG,
    DIR_DELAY_IMPORT,
    DIR_COM_DESCRIPTOR,
)


@dataclass(frozen=True)
class RebuildOptions:
    """Choices for :func:`rebuild_pe`.

    * ``rebuild_imports``: build a new import directory (otherwise the image's
      own import directory is kept and its lookup values are put back into the
      IAT).
    * ``trim_trailing_zeros``: drop zero bytes at the end of each section's file data.
    * ``clear_dynamic_base``: clear DYNAMIC_BASE so Windows loads the file at its
      ImageBase.
    * ``repair_header``: fix damaged alignments and section tables first
      (see :func:`repair_header`).
    * ``import_section_name``: name of the new section (at most 8 bytes).
    * ``max_gap`` / ``min_run``: IAT run grouping (see :func:`.iat_scan.find_iat_runs`).
    * ``use_import_directory``, ``trace_stubs``, ``require_code_refs``,
      ``delay_imports``, ``scan_ranges``: see :class:`.iat_analysis.AnalysisOptions`.
    * ``relocations``: :data:`RELOCATIONS_AUTO`, ``KEEP`` or ``STRIP``.
    * ``tls_callbacks``: :data:`TLS_KEEP`, :data:`TLS_CLEAR_OUTSIDE_ENTRY` or
      :data:`TLS_CLEAR`.
    * ``reset_security_cookie``: put the load config's security cookie back to
      its default value, so that it is initialised again at load time.
    * ``restore_cfg_pointers``: point CFG function pointers that hold run-time
      addresses at equivalent stubs inside the image.
    * ``extend_virtual_size``: keep non-zero bytes after a section's VirtualSize.
    * ``fill_directories_from_disk``: fill data directories that are empty in
      memory from the headers on disk (when :func:`rebuild_pe` gets them).
    """

    rebuild_imports: bool = True
    trim_trailing_zeros: bool = False
    clear_dynamic_base: bool = False
    repair_header: bool = True
    import_section_name: str = DEFAULT_IMPORT_SECTION_NAME
    max_gap: int = 1
    min_run: int = 1
    use_import_directory: bool = True
    trace_stubs: bool = True
    trace_hops: int = DEFAULT_TRACE_HOPS
    require_code_refs: bool = True
    delay_imports: str = DELAY_KEEP
    scan_ranges: Optional[tuple[tuple[int, int], ...]] = None
    relocations: str = RELOCATIONS_AUTO
    tls_callbacks: str = TLS_KEEP
    reset_security_cookie: bool = True
    restore_cfg_pointers: bool = True
    extend_virtual_size: bool = True
    fill_directories_from_disk: bool = True

    def analysis_options(self) -> AnalysisOptions:
        return AnalysisOptions(
            max_gap=self.max_gap,
            min_run=self.min_run,
            use_import_directory=self.use_import_directory,
            trace_stubs=self.trace_stubs,
            trace_hops=self.trace_hops,
            require_code_refs=self.require_code_refs,
            delay_imports=self.delay_imports,
            ranges=self.scan_ranges,
        )


@dataclass(frozen=True)
class RebuildResult:
    """The rebuilt file and what went into it.

    ``import_problem`` explains why imports were not rebuilt although they
    should have been (empty otherwise).  ``inputs`` is the caller's description
    of the inputs, shown in reports.
    """

    data: bytes
    header: PEHeader
    image_base: int
    entry_point: int
    scan: Optional[IATScanResult]
    import_table: Optional[ImportTable]
    warnings: tuple[str, ...]
    analysis: Optional[IATAnalysis] = None
    entry_point_source: str = ""
    import_problem: str = ""
    rebuild_imports: bool = True
    relocations: RelocationReport = field(default_factory=RelocationReport)
    relocations_stripped: bool = False
    tls: TlsReport = field(default_factory=TlsReport)
    tls_removed: tuple[TlsCallback, ...] = ()
    load_config: LoadConfigReport = field(default_factory=LoadConfigReport)
    cookie_reset: bool = False
    cfg_restored: tuple[str, ...] = ()
    overlay_size: int = 0
    directories_filled: tuple[str, ...] = ()
    lookup_values_restored: int = 0
    inputs: tuple[tuple[str, str], ...] = ()
    inferred_base: Optional[int] = None
    """Where the relocated pointers say the image was loaded, when that is
    not the load base the rebuild used (see :func:`.fixups.infer_load_base`)."""

    @property
    def imports(self) -> list[IATEntry]:
        return self.import_table.entries if self.import_table is not None else []


def repair_header(header: PEHeader, image_length: int) -> tuple[PEHeader, list[str]]:
    """Fix header values that commonly break in memory images.

    * An invalid SectionAlignment becomes 0x1000; an invalid FileAlignment becomes
      0x200 (or SectionAlignment for images aligned below a page).
    * Section entries at RVA 0 (they would overlap the headers) are dropped;
      entries that start at the same RVA are merged into one.
    * Sections are sorted by address.
    * A section with no size, or one that runs into the next section or past the
      end of the image (``max(image_length, SizeOfImage)``), gets the size of the
      space up to the next section (or the end).
    * IMAGE_FILE_EXECUTABLE_IMAGE is set.
    * Data directories hidden by a NumberOfRvaAndSizes below 16 (while the
      optional header still holds all 16 entries) are used again when they
      lie inside the image.

    Returns the repaired header and a note for every change.
    """
    notes: list[str] = []
    section_alignment = header.section_alignment
    if not is_power_of_two(section_alignment) or section_alignment > MAX_SECTION_ALIGNMENT:
        notes.append(f"SectionAlignment {section_alignment!r} is invalid; using {PAGE_SIZE:#x}")
        section_alignment = PAGE_SIZE
    file_alignment = header.file_alignment
    if section_alignment < PAGE_SIZE:
        if file_alignment != section_alignment:
            notes.append(f"FileAlignment {file_alignment!r} set to SectionAlignment {section_alignment:#x}")
            file_alignment = section_alignment
    elif (
        not is_power_of_two(file_alignment)
        or not MIN_FILE_ALIGNMENT <= file_alignment <= min(section_alignment, MAX_FILE_ALIGNMENT)
    ):
        notes.append(f"FileAlignment {file_alignment!r} is invalid; using {MIN_FILE_ALIGNMENT:#x}")
        file_alignment = MIN_FILE_ALIGNMENT

    sections = []
    by_address: dict[int, int] = {}
    for section in header.sections:
        if section.vaddr == 0:
            notes.append(f"section {section.name!r} at RVA 0 would overlap the headers and was dropped")
            continue
        if section.vaddr in by_address:
            index = by_address[section.vaddr]
            other = sections[index]
            sections[index] = replace(
                other,
                vsize=max(other.virtual_extent, section.virtual_extent),
                raw_size=max(other.raw_size, section.raw_size),
                characteristics=other.characteristics | section.characteristics,
            )
            notes.append(
                f"sections {other.name!r} and {section.name!r} both start at RVA {section.vaddr:#x} and were merged"
            )
            continue
        by_address[section.vaddr] = len(sections)
        sections.append(section)
    ordered = sorted(sections, key=lambda section: section.vaddr)
    if ordered != sections:
        notes.append("the section table was sorted by address")
    image_end = max(int(image_length), header.size_of_image)
    repaired: list[Section] = []
    for index, section in enumerate(ordered):
        if index + 1 < len(ordered):
            room = ordered[index + 1].vaddr - section.vaddr
        else:
            room = image_end - section.vaddr
        extent = section.virtual_extent
        if room > 0 and (extent == 0 or extent > room):
            notes.append(
                f"section {section.name!r}: virtual size {extent:#x} replaced by {room:#x} "
                f"({'it had no size' if extent == 0 else 'it overlapped what follows'})"
            )
            section = replace(section, vsize=room)
        repaired.append(section)

    characteristics = header.characteristics
    if not characteristics & FILE_EXECUTABLE_IMAGE:
        notes.append("IMAGE_FILE_EXECUTABLE_IMAGE was set")
        characteristics |= FILE_EXECUTABLE_IMAGE
    directories = _hidden_directories(header, image_end, notes)
    if not notes:
        return header, notes
    return (
        replace(
            header,
            file_alignment=file_alignment,
            section_alignment=section_alignment,
            sections=repaired,
            characteristics=characteristics,
            data_directories=directories,
        ),
        notes,
    )


def _hidden_directories(header: PEHeader, image_end: int, notes: list[str]) -> list[DataDirectory]:
    """The header's data directories plus those that a NumberOfRvaAndSizes
    below 16 hides although the optional header holds them (an anti-dump
    edit; the rebuilt file always has 16 entries): an entry is used again when
    it lies inside the image."""
    directories = list(header.data_directories)
    shown = len(directories)
    if shown >= NUMBER_OF_DIRECTORY_ENTRIES:
        return directories
    start = OPT_DATA_DIRECTORIES_64 if header.magic == PE32_PLUS_MAGIC else OPT_DATA_DIRECTORIES_32
    available = min(NUMBER_OF_DIRECTORY_ENTRIES, max(0, header.size_of_optional_header - start) // 8)
    table = header.e_lfanew + 24 + start  # signature and file header, then the optional header
    raw = header.raw_headers
    recovered = []
    for index in range(shown, available):
        offset = table + index * 8
        if offset + 8 > len(raw):
            break
        rva, size = struct.unpack_from("<II", raw, offset)
        if index != DIR_SECURITY and rva and size and rva + size <= image_end:  # Security holds a file offset
            directories += [DataDirectory()] * (index - len(directories)) + [DataDirectory(rva, size)]
            recovered.append(DIRECTORY_NAMES[index])
    if recovered:
        notes.append(
            f"NumberOfRvaAndSizes was {header.number_of_rva_and_sizes}, which hides data directories the header "
            f"still holds; {', '.join(recovered)} were recovered"
        )
    return directories


def _directories(header: PEHeader) -> list[DataDirectory]:
    return [header.directory(index) for index in range(NUMBER_OF_DIRECTORY_ENTRIES)]


def fill_empty_directories(
    header: PEHeader, disk_header: PEHeader, image: Buffer
) -> tuple[PEHeader, list[str], list[str]]:
    """Fill data directories that are empty in ``header`` (the in-memory
    headers) from ``disk_header`` when the disk entry points at non-zero data
    inside a section of the memory image ``image``.

    Only directories that describe data inside the image are considered
    (Export, Resource, Exception, Base Relocation, Debug, TLS, Load Config,
    Delay Import, CLR); Import, IAT, Bound Import and Security never are.
    Returns ``(header, notes, names of the filled directories)``."""
    blob = bytes(image)
    directories = _directories(header)
    notes: list[str] = []
    filled: list[str] = []
    for index in _FILLABLE_DIRECTORIES:
        current, disk = directories[index], disk_header.directory(index)
        if current.rva or not disk.is_present:
            continue
        if disk.rva + disk.size > len(blob) or header.section_for_rva(disk.rva) is None:
            continue
        if not blob[disk.rva : disk.rva + min(disk.size, PAGE_SIZE)].strip(b"\x00"):
            continue
        directories[index] = disk
        filled.append(DIRECTORY_NAMES[index])
        notes.append(
            f"the {DIRECTORY_NAMES[index]} directory was empty in memory and was taken from the headers on disk "
            f"(RVA {disk.rva:#x}, {disk.size:#x} bytes)"
        )
    if not filled:
        return header, notes, filled
    return replace(header, data_directories=directories), notes, filled


def _verify(data: bytes, header: PEHeader, table: ImportTable) -> None:
    """The written file must import exactly what was built and hold the lookup
    values in every IAT slot that has file data."""
    expected = sorted((entry.rva, entry.module.lower(), entry.name) for entry in table.entries)
    found = sorted((entry.rva, entry.module.lower(), entry.name) for entry in parse_imports(data, header))
    if found != expected:
        raise BuildError("self-check failed: the rebuilt import directory does not parse back to the scanned IAT")
    space = RegionSpace.for_file(data, header)
    for rva, value in table.thunks:
        section = header.section_for_rva(rva)
        if section is None:
            raise BuildError(f"self-check failed: IAT slot {rva:#x} is outside every section")
        if rva + table.pointer_size <= section.vaddr + section.raw_size and space.ptr(rva, table.pointer_size) != value:
            raise BuildError(f"self-check failed: IAT slot {rva:#x} does not hold its lookup value")


def _apply(image: bytearray, patches: Sequence[tuple[int, bytes]]) -> None:
    for rva, data in patches:
        if 0 <= rva and rva + len(data) <= len(image):
            image[rva : rva + len(data)] = data


def _main_code_section(header: PEHeader) -> Optional[Section]:
    code = [section for section in header.sections if section.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE)]
    if not code:
        return None
    return max(code, key=lambda section: (section.virtual_extent, -section.vaddr))


_CANCEL_POLL_INTERVAL = 256
"""Descriptors or IAT entries handled between two polls of the cancel callback."""


def _restore_lookup_values(
    image: bytearray, header: PEHeader, notes: list[str], is_cancelled: Optional[CancelCallback] = None
) -> int:
    """Dump mode: write the import directory's lookup values back into the IAT
    (as on disk, before binding) and clear the binding time stamps.

    The image is copied once (to parse the directory); slots are read from it
    in place, and a DLL whose descriptors have no lookup table is reported
    once however many such descriptors name it."""

    def poll(count: int) -> None:
        if is_cancelled is not None and count % _CANCEL_POLL_INTERVAL == 0 and is_cancelled():
            raise Cancelled("rebuild cancelled")

    directory = read_import_directory(bytes(image), header)
    size = header.pointer_size
    fmt = "<Q" if size == 8 else "<I"
    restored = 0
    steps = 0
    for descriptor in directory.descriptors:
        for entry, value in zip(descriptor.entries, descriptor.thunks):
            poll(steps)
            steps += 1
            struct.pack_into(fmt, image, entry.rva, value)
            restored += 1
        if descriptor.timestamp or descriptor.forwarder_chain:
            struct.pack_into("<II", image, descriptor.rva + 4, 0, 0)
    flag = ORDINAL_FLAG64 if size == 8 else ORDINAL_FLAG32
    reported: set[str] = set()
    for _rva, module, first_thunk in directory.without_lookup:
        poll(steps)
        steps += 1
        if module.lower() in reported:
            continue
        value = slot_value(image, first_thunk, size) or 0
        if value and not value & flag and value > min(MAX_THUNK_RVA, len(image)):
            reported.add(module.lower())
            notes.append(
                f"the import descriptor of {module} has no OriginalFirstThunk and its IAT holds resolved addresses, "
                "which the loader would read as names; use Rebuild PE to rebuild the imports instead"
            )
    return restored


def _reset_delay_slots(
    blob: bytes,
    header: PEHeader,
    image_base: int,
    notes: list[str],
    is_cancelled: Optional[CancelCallback] = None,
) -> list[tuple[int, bytes]]:
    """Dump mode: patches that reset bound delay-load IAT slots to their
    delay-load thunks and clear the stored module handles (as Rebuild PE does);
    a descriptor whose slots cannot be reset is reported."""
    delays, problems = read_delay_directory(blob, header, image_base)
    if problems:
        notes.append(f"{len(problems)} problem(s) in the delay-load directory: {problems[0]}")
    outcomes, patches, _entries = _delay(blob, header, image_base, delays, DELAY_KEEP, [], is_cancelled)
    reset = [outcome for outcome in outcomes if outcome.action == "delayed" and outcome.bound]
    if reset:
        notes.append(
            f"{sum(outcome.bound for outcome in reset)} bound delay-load IAT slot(s) of "
            f"{len(reset)} module(s) were reset to their delay-load thunks"
        )
    for outcome in outcomes:
        if outcome.action == "imported":
            notes.append(
                f"the delay-load IAT of {outcome.module} still holds {outcome.bound} resolved address(es) of the "
                "dumped process (no delay-load thunk to reset them to); use Rebuild PE to rebuild the imports instead"
            )
    return patches


def rebuild_pe(
    mapped_data: Buffer,
    module_exports: ExportsInput = None,
    image_base: Optional[int] = None,
    *,
    header: Optional[PEHeader] = None,
    oep: Optional[int] = None,
    options: Optional[RebuildOptions] = None,
    progress: Optional[ProgressCallback] = None,
    is_cancelled: Optional[CancelCallback] = None,
    memory_reader: Optional[MemoryReader] = None,
    private_ranges: Optional[Sequence[tuple[int, int]]] = None,
    overrides: Optional[ImportOverrides] = None,
    overlay: Optional[bytes] = None,
    disk_header: Optional[PEHeader] = None,
    oep_source: str = "",
    inputs: Sequence[tuple[str, str]] = (),
) -> RebuildResult:
    """Rebuild a PE file from ``mapped_data``, the memory image of a module.

    * ``module_exports``: exports of the other modules in the process (a
      mapping or an :class:`~.exports.ExportIndex`, see
      :func:`.exports.build_export_index`).  Without them only the import and
      delay-load directories found in memory are used.
    * ``image_base``: where the image was loaded (default: its header's
      ImageBase); it becomes the ImageBase of the output.
    * ``header``: headers to use instead of the ones at the start of the image,
      for example from the file on disk when the in-memory headers were erased.
    * ``disk_header``: the headers of the file on disk, used to fill data
      directories the in-memory headers lost.
    * ``oep``: entry point RVA (default: the header's AddressOfEntryPoint);
      ``oep_source`` says where it came from, for reports.
    * ``memory_reader``, ``private_ranges``, ``overrides``: see
      :func:`.iat_analysis.analyze_iat`.
    * ``overlay``: bytes to append after the last section (the original file's
      overlay, see :func:`.overlay.find_overlay`).

    Raises a :class:`~.errors.PERebuilderError` subclass on failure.
    """
    opts = options if options is not None else RebuildOptions()
    if not isinstance(opts, RebuildOptions):
        raise BuildError("options must be a RebuildOptions instance")
    if opts.relocations not in (RELOCATIONS_AUTO, RELOCATIONS_KEEP, RELOCATIONS_STRIP):
        raise BuildError(f"unknown relocation policy {opts.relocations!r}")
    if opts.tls_callbacks not in (TLS_KEEP, TLS_CLEAR_OUTSIDE_ENTRY, TLS_CLEAR):
        raise BuildError(f"unknown TLS callback policy {opts.tls_callbacks!r}")
    blob = bytes(mapped_data)
    if len(blob) > MAX_IMAGE_SIZE:
        raise LayoutError(f"the image is {len(blob):#x} bytes; the limit is {MAX_IMAGE_SIZE:#x}")
    notes: list[str] = []
    if header is None:
        header = parse_pe_header(blob)
    filled: list[str] = []
    if disk_header is not None and opts.fill_directories_from_disk:
        header, fill_notes, filled = fill_empty_directories(header, disk_header, blob)
        notes.extend(fill_notes)
    if opts.repair_header:
        header, fixes = repair_header(header, len(blob))
        notes.extend(fixes)
    base = header.image_base if image_base is None else image_base
    size = header.pointer_size
    if (
        isinstance(base, bool)
        or not isinstance(base, int)
        or base < 0
        or base + len(blob) > 1 << (8 * size)
    ):
        # Checked before any base + RVA value is packed into a pointer.
        raise BuildError(f"image base {base!r} does not fit a {'PE32+' if size == 8 else 'PE32'} image")
    image = bytearray(blob)
    entry_point = header.entry_point if oep is None else oep
    entry_source = oep_source or ("the header's AddressOfEntryPoint" if oep is None else "given by the caller")
    patches: list[tuple[int, bytes]] = []

    # ---- run-time state in the headers' data structures
    relocations = analyze_relocations(blob, header, base, is_cancelled=is_cancelled)
    load_config = read_load_config(blob, header, base)
    notes.extend(f"load config: {problem}; it was left unchanged" for problem in load_config.problems)
    # The stubs are x86 byte patterns (ret, jmp rax): other machines keep their pointers.
    restore_cfg = opts.restore_cfg_pointers and header.machine in (MACHINE_I386, MACHINE_AMD64)
    if opts.restore_cfg_pointers and not restore_cfg and load_config.runtime_cfg_slots:
        notes.append(
            f"the CFG pointers were not repaired: stubs are only looked for in x86 and x64 code, not "
            f"{header.machine_name} code"
        )
    stubs = (
        find_nop_stubs(blob, header, is_cancelled=is_cancelled)
        if restore_cfg and load_config.runtime_cfg_slots
        else None
    )
    config_patches, cfg_restored, cfg_missing = load_config_patches(
        load_config, size, base, reset_cookie=opts.reset_security_cookie, stubs=stubs
    )
    patches += config_patches
    cookie_reset = opts.reset_security_cookie and load_config.cookie_changed
    if cookie_reset:
        notes.append(
            f"the security cookie held its run-time value {load_config.cookie_value:#x}; it was reset to the default "
            f"{load_config.cookie_default:#x} so that it is initialised again"
        )
    if cfg_restored:
        notes.append(
            f"{', '.join(cfg_restored)} held run-time addresses; they now point to equivalent stubs in the image"
        )
    runtime_cfg = load_config.runtime_cfg_slots if not restore_cfg else []
    missing = list(cfg_missing) + [slot.label for slot in runtime_cfg]
    if missing:
        notes.append(
            f"{', '.join(missing)} still hold run-time addresses of this process; keep GUARD_CF set so that the "
            "loader replaces them"
        )

    tls = read_tls(blob, header, base)
    entry_section = header.section_for_rva(entry_point)
    stub_section = header.section_for_rva(header.entry_point)
    removed: tuple[TlsCallback, ...] = ()
    notes.extend(f"TLS directory: {problem}" for problem in tls.problems)
    if tls.callbacks:
        if opts.tls_callbacks == TLS_CLEAR:
            keep: Callable[[TlsCallback], bool] = lambda callback: False  # noqa: E731
        elif opts.tls_callbacks == TLS_CLEAR_OUTSIDE_ENTRY and entry_section is not None:
            keep = lambda callback: callback.section == entry_section.name  # noqa: E731
        else:
            if opts.tls_callbacks == TLS_CLEAR_OUTSIDE_ENTRY:
                notes.append(
                    f"the TLS callback policy was not applied: the entry point (RVA {entry_point:#x}) is in no "
                    "section, so every TLS callback was kept"
                )
            keep = lambda callback: True  # noqa: E731
        removed = tuple(callback for callback in tls.callbacks if not keep(callback))
        if removed and tls.truncated and len(removed) < len(tls.callbacks):
            # Rewriting the array would end it before the callbacks that were not read.
            notes.append(
                f"the TLS callback policy was not applied: the array holds at least {len(tls.callbacks) + 1} "
                f"callbacks and only the first {len(tls.callbacks)} were read, so every callback was kept"
            )
            removed = ()
        patches += tls_patches(tls, keep, size)
        if removed and tls.truncated:
            notes.append(f"at least {len(removed) + 1} TLS callback(s) were removed")
        elif removed:
            notes.append(f"{len(removed)} TLS callback(s) were removed")
        elif stub_section is not None and entry_section is not None and stub_section.name != entry_section.name:
            suspicious = [callback for callback in tls.callbacks if callback.section == stub_section.name]
            if suspicious:
                notes.append(
                    f"{len(suspicious)} TLS callback(s) lie in section {stub_section.name!r}, where the header's "
                    "entry point (probably the unpacking stub) is; they run before the entry point and may unpack "
                    "again - set TLS Callbacks to remove them if the rebuilt file crashes"
                )

    # ---- imports
    analysis: Optional[IATAnalysis] = None
    table: Optional[ImportTable] = None
    import_problem = ""
    restored_values = 0
    if opts.rebuild_imports:
        analysis = analyze_iat(
            blob,
            header,
            module_exports,
            base,
            options=opts.analysis_options(),
            memory_reader=memory_reader,
            private_ranges=private_ranges,
            overrides=overrides,
            progress=progress,
            is_cancelled=is_cancelled,
        )
        notes.extend(analysis.notes)
        patches += list(analysis.patches)
        if not analysis.entries:
            if not analysis.export_count and not analysis.directory.descriptors:
                import_problem = (
                    "no module exports were given and the memory image has no usable import directory, so the "
                    "import directory was left unchanged"
                )
            else:
                import_problem = "no IAT slots matched the given exports, so the import directory was left unchanged"
            notes.append(import_problem)
    else:
        restored_values = _restore_lookup_values(image, header, notes, is_cancelled)
        patches += _reset_delay_slots(blob, header, base, notes, is_cancelled)
        if restored_values and header.directory(DIR_BOUND_IMPORT).is_present:
            directories = _directories(header)
            directories[DIR_BOUND_IMPORT] = DataDirectory()
            header = replace(header, data_directories=directories)
            notes.append("the Bound Import directory was cleared because the IAT now holds lookup values")
    if is_cancelled is not None and is_cancelled():
        raise Cancelled("rebuild cancelled")

    _apply(image, patches)
    sections = unmap_sections(
        image, header, trim_trailing_zeros=opts.trim_trailing_zeros, extend_virtual_size=opts.extend_virtual_size,
        warnings=notes,
    )
    if analysis is not None and analysis.entries:
        rva = next_section_rva(header, [section for _, section in sections])
        table = build_import_table(analysis.entries, rva, pointer_size=size, alignment=header.file_alignment)

    # ---- relocations
    inferred_base: Optional[int] = None
    if relocations.mismatched and not relocations.fatal:
        found = infer_load_base(blob, header, preferred=base, is_cancelled=is_cancelled)
        if found is not None and found != base:
            inferred_base = found
    if inferred_base is not None:
        # The directory describes the image; the load base given is wrong.
        strip = opts.relocations == RELOCATIONS_STRIP
        notes.append(
            f"the image seems to be loaded at {inferred_base:#x}: {relocations.pointer_entries - relocations.in_image} "
            f"of its {relocations.pointer_entries} relocated pointers point outside the image at the load base "
            f"{base:#x} used, but into it at {inferred_base:#x} - the load base is wrong, not the relocation "
            f"directory. The rebuilt file has ImageBase {base:#x} while its pointers were relocated for "
            f"{inferred_base:#x}; rebuild it with the load base {inferred_base:#x}"
            + ("" if strip else " (the relocations were kept)")
        )
    else:
        strip = opts.relocations == RELOCATIONS_STRIP or (opts.relocations == RELOCATIONS_AUTO and relocations.broken)
    if relocations.broken and inferred_base is None:
        why = relocations.problems[0] if relocations.fatal else (
            f"only {relocations.in_image} of {relocations.pointer_entries} relocated pointers point into the image"
        )
        notes.append(
            f"the base relocation directory is unusable ({why})"
            + ("; it was removed" if strip else "; the file will fail to load or crash when Windows relocates it")
        )
    elif relocations.problems:
        notes.append(f"the base relocation directory has problems: {relocations.problems[0]}")
    if relocations.stub_only and not strip:
        notes.append(
            "the base relocations only cover section "
            f"{relocations.sections[0]!r} (where the header's entry point is), not {', '.join(relocations.uncovered_code)}; "
            "they probably describe a packer's stub - if the file crashes after relocation, set Base Relocations to "
            "strip"
        )
    if strip:
        directories = _directories(header)
        directories[DIR_BASERELOC] = DataDirectory()
        header = replace(
            header,
            data_directories=directories,
            characteristics=header.characteristics | FILE_RELOCS_STRIPPED,
            dll_characteristics=header.dll_characteristics & ~DLLCHAR_DYNAMIC_BASE,
        )
        if opts.relocations == RELOCATIONS_STRIP:
            notes.append("the base relocations were removed; the file only loads at its ImageBase")
        if header.is_dll:
            notes.append("a DLL without relocations can only be loaded at its ImageBase")

    # ---- entry point
    main_code = _main_code_section(header)
    disk_entry = disk_header.entry_point if disk_header is not None else header.entry_point
    if (
        opts.rebuild_imports
        and entry_point == header.entry_point == disk_entry
        and entry_section is not None
        and main_code is not None
        and entry_section.name != main_code.name
    ):
        notes.append(
            f"the entry point is the header's AddressOfEntryPoint (RVA {entry_point:#x} in section "
            f"{entry_section.name!r}), but most code is in section {main_code.name!r}; in a packed program this is "
            "the unpacking stub - pick the original entry point with Rebuild PE with Entry Point Here"
        )

    data = write_pe(
        header,
        sections,
        table,
        entry_point,
        image_base=base,
        import_section_name=opts.import_section_name,
        clear_dynamic_base=opts.clear_dynamic_base,
        warnings=notes,
    )
    overlay_size = 0
    if overlay:
        data = append_overlay(data, overlay)
        overlay_size = len(overlay)
    out_header = parse_pe_header(data)
    if table is not None:
        _verify(data, out_header, table)
    return RebuildResult(
        data=data,
        header=out_header,
        image_base=out_header.image_base,
        entry_point=out_header.entry_point,
        scan=analysis.scan if analysis is not None and (analysis.export_count or analysis.scan.runs) else None,
        import_table=table,
        warnings=tuple(notes),
        analysis=analysis,
        entry_point_source=entry_source,
        import_problem=import_problem,
        rebuild_imports=opts.rebuild_imports,
        relocations=relocations,
        relocations_stripped=strip,
        tls=tls,
        tls_removed=removed,
        load_config=load_config,
        cookie_reset=cookie_reset,
        cfg_restored=tuple(cfg_restored),
        overlay_size=overlay_size,
        directories_filled=tuple(filled),
        lookup_values_restored=restored_values,
        inputs=tuple(inputs),
        inferred_base=inferred_base,
    )
