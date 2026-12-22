"""Deterministic plain-text and Markdown summaries of IAT scans and rebuilds.

Addresses can be rendered as links (``link(address) -> URL``) so that a report
shown by the host application navigates to them.  When the addresses of the
view the user looks at differ from the process addresses (a dump opened as a
Raw view, or a view that is not rebased), pass ``view_base`` to show both.
"""

from __future__ import annotations

from bisect import bisect_left
from typing import Callable, Optional, Sequence, Union

from .iat_analysis import IATAnalysis
from .iat_scan import IATScanResult
from .models import SOURCE_LABELS, IATEntry
from .pe_parser import PEHeader
from .rebuild import RebuildResult

__all__ = [
    "MAX_REPORT_ROWS",
    "NOTHING_FOUND_HINTS",
    "escape_markdown",
    "module_counts",
    "render_rebuild_markdown",
    "render_rebuild_text",
    "render_scan_markdown",
    "render_scan_text",
    "section_flags",
    "source_counts",
]

MAX_REPORT_ROWS = 5000
_MARKDOWN_SPECIAL = frozenset("\\`*_[]<>|#~")
NOTHING_FOUND_HINTS = (
    "the module base is wrong: check PE Rebuilder > Set Module Base... (and, with a module map, that its module "
    "bases are those of the process the dump came from)",
    "the export information does not match the process: a module map written for another run, or DLL files on "
    "disk that differ from the loaded ones",
    "the IAT Minimum Run Length setting is above 1 and the imports are spread out",
    "the IAT lies outside the module image (in memory a packer allocated), which is not scanned",
    "the imports are redirected through stubs that are not recognised",
)

LinkFunction = Callable[[int], str]
ScanInput = Union[IATScanResult, IATAnalysis]


MAX_NAME_SHOWN = 256
"""Characters of one name (import, DLL, export) shown in a report row; the rest
is cut so that crafted names of thousands of characters cannot inflate a
report of thousands of rows."""


def _name(text: object) -> str:
    value = str(text)
    if len(value) <= MAX_NAME_SHOWN:
        return value
    return f"{value[:MAX_NAME_SHOWN]}... ({len(value) - MAX_NAME_SHOWN} more characters)"


def escape_markdown(text: object) -> str:
    """Escape Markdown syntax and replace control characters in ``text``."""
    out = []
    for char in str(text):
        if char in _MARKDOWN_SPECIAL:
            out.append("\\" + char)
        elif char in "\r\n\t":
            out.append(" ")
        elif ord(char) < 0x20 or 0x7F <= ord(char) < 0xA0 or 0xD800 <= ord(char) <= 0xDFFF:
            out.append("�")
        else:
            out.append(char)
    return "".join(out)


def _plain(text: object) -> str:
    return "".join(
        "�" if ord(char) < 0x20 or 0x7F <= ord(char) < 0xA0 or 0xD800 <= ord(char) <= 0xDFFF else char
        for char in str(text)
    )


def _plural(count: int, word: str, suffix: str = "s") -> str:
    return f"{count} {word}{'' if count == 1 else suffix}"


def module_counts(entries: Sequence[IATEntry]) -> list[tuple[str, int]]:
    """``(module, number of entries)`` sorted case-insensitively by module."""
    counts: dict[str, list] = {}
    for entry in entries:
        key = entry.module.lower()
        if key not in counts:
            counts[key] = [entry.module, 0]
        counts[key][1] += 1
    return [(name, count) for _, (name, count) in sorted(counts.items())]


def source_counts(entries: Sequence[IATEntry]) -> list[tuple[str, int]]:
    """``(source label, count)`` in a fixed order, for the sources present."""
    counts: dict[str, int] = {}
    for entry in entries:
        counts[entry.source] = counts.get(entry.source, 0) + 1
    order = list(SOURCE_LABELS)
    return [
        (SOURCE_LABELS.get(source, source), counts[source])
        for source in sorted(counts, key=lambda item: (order.index(item) if item in order else len(order), item))
    ]


def section_flags(characteristics: int) -> str:
    """``rwx``-style summary of a section's memory permissions."""
    return "".join(
        letter if characteristics & bit else "-"
        for letter, bit in (("r", 0x40000000), ("w", 0x80000000), ("x", 0x20000000))
    )


class _Addresses:
    """Formats image addresses for one report."""

    def __init__(self, image_base: int, view_base: Optional[int], link: Optional[LinkFunction]) -> None:
        self.image_base = image_base
        self.view_base = image_base if view_base is None else view_base
        self.dual = view_base is not None and view_base != image_base
        self.link = link

    def view(self, rva: int, *, markdown: bool = True) -> str:
        address = self.view_base + rva
        text = f"{address:#x}"
        if markdown and self.link is not None:
            return f"[{text}]({self.link(address)})"
        return text

    def process(self, rva: int) -> str:
        return f"{self.image_base + rva:#x}"

    def cells(self, rva: int) -> str:
        """One (or, with two bases, two) Markdown table cells."""
        if self.dual:
            return f"{self.view(rva)} | {self.process(rva)}"
        return self.view(rva)

    def headers(self, name: str) -> tuple[str, str]:
        if self.dual:
            prefix = "" if name in ("Slot", "Address") else f"{name} "
            return f"{prefix}View address | {prefix}Process address", "---|---"
        return name, "---"

    def inline(self, rva: int) -> str:
        """A Markdown address outside tables (both addresses with two bases)."""
        if self.dual:
            return f"{self.view(rva)} (process {self.process(rva)})"
        return self.view(rva)

    def plain(self, rva: int) -> str:
        if self.dual:
            return f"{self.view(rva, markdown=False)} (process {self.process(rva)})"
        return self.view(rva, markdown=False)


def _as_analysis(scan: ScanInput) -> IATAnalysis:
    return scan if isinstance(scan, IATAnalysis) else IATAnalysis.from_scan(scan)


class _EntriesByRva:
    """The imported entries inside a run, found by binary search instead of a
    walk over every entry for every run."""

    def __init__(self, entries: Sequence[IATEntry]) -> None:
        self.ordered = sorted(entries, key=lambda entry: entry.rva)
        self.rvas = [entry.rva for entry in self.ordered]

    def inside(self, start: int, end: int) -> list[IATEntry]:
        """Entries with ``start <= rva < end``, in RVA order."""
        return self.ordered[bisect_left(self.rvas, start) : bisect_left(self.rvas, end)]


def _more(lines: list[str], count: int) -> None:
    """After a plain-text section cut at :data:`MAX_REPORT_ROWS` lines, say
    how many were left out."""
    if count > MAX_REPORT_ROWS:
        lines.append(f"... {count - MAX_REPORT_ROWS} more")


def _modules_in_order(entries: Sequence[IATEntry]) -> list[str]:
    seen: list[str] = []
    for entry in entries:
        if entry.module not in seen:
            seen.append(entry.module)
    return seen


def _scan_summary(analysis: IATAnalysis) -> str:
    entries = analysis.entries
    return (
        f"{_plural(len(entries), 'IAT slot')} in {_plural(len(analysis.runs), 'run')} "
        f"from {_plural(len(module_counts(entries)), 'module')}"
    )


def _inputs_markdown(inputs: Sequence[tuple[str, str]]) -> list[str]:
    if not inputs:
        return []
    lines = ["## Inputs", ""]
    lines += [f"- {escape_markdown(label)}: {escape_markdown(value)}" for label, value in inputs]
    return lines + [""]


def _nothing_found(analysis: IATAnalysis, addresses: _Addresses) -> list[str]:
    lines = [
        "No IAT slots were found.",
        "",
        f"The image was scanned as loaded at {analysis.image_base:#x}, against "
        f"{_plural(analysis.export_count, 'export')} of {_plural(analysis.export_modules, 'module')}.",
    ]
    if analysis.directory.present and not analysis.directory.descriptors:
        lines.append("The import directory in memory is present but not usable.")
    lines += ["", "Likely causes:", ""]
    lines += [f"- {escape_markdown(hint)}" for hint in NOTHING_FOUND_HINTS]
    return lines


def render_scan_markdown(
    scan: ScanInput,
    *,
    title: str = "IAT scan",
    link: Optional[LinkFunction] = None,
    view_base: Optional[int] = None,
) -> str:
    analysis = _as_analysis(scan)
    addresses = _Addresses(analysis.image_base, view_base, link)
    lines = [f"# {escape_markdown(title)}", "", _scan_summary(analysis) + ".", ""]
    if addresses.dual:
        lines += [
            f"View addresses start at {addresses.view_base:#x}; the module was loaded at {analysis.image_base:#x} "
            "in its process.",
            "",
        ]
    lines += _inputs_markdown(analysis.inputs)
    entries = analysis.entries
    if not entries:
        lines += _nothing_found(analysis, addresses)
    if analysis.runs:
        start_name, start_rule = addresses.headers("Start")
        end_name, end_rule = addresses.headers("End")
        lines += [
            "## Runs",
            "",
            f"| Run | {start_name} | {end_name} | Slots | Modules |",
            f"|---|{start_rule}|{end_rule}|---|---|",
        ]
        by_rva = _EntriesByRva(entries)
        for index, run in enumerate(analysis.runs[:MAX_REPORT_ROWS], 1):
            # What is imported from the run's slots (after the import directory,
            # delay-load handling and overrides), not the raw scan's guesses.
            inside = by_rva.inside(run.start_rva, run.end_rva)
            modules = ", ".join(escape_markdown(_name(module)) for module in _modules_in_order(inside))
            lines.append(
                f"| {index} | {addresses.cells(run.start_rva)} | {addresses.cells(run.end_rva)} | "
                f"{len(inside)} | {modules} |"
            )
        if len(analysis.runs) > MAX_REPORT_ROWS:
            lines.append(f"\n{len(analysis.runs) - MAX_REPORT_ROWS} more runs are not shown.")
        lines.append("")
    if entries:
        name, rule = addresses.headers("Slot")
        sources = ", ".join(f"{count} {label}" for label, count in source_counts(entries))
        lines += [
            "## Slots",
            "",
            f"Sources: {sources}.",
            "",
            f"| {name} | Module | Function | Source |",
            f"|{rule}|---|---|---|",
        ]
        for entry in entries[:MAX_REPORT_ROWS]:
            lines.append(
                f"| {addresses.cells(entry.rva)} | {escape_markdown(_name(entry.module))} | {escape_markdown(_name(entry.name))} | "
                f"{escape_markdown(SOURCE_LABELS.get(entry.source, entry.source))} |"
            )
        if len(entries) > MAX_REPORT_ROWS:
            lines.append(f"\n{len(entries) - MAX_REPORT_ROWS} more slots are not shown.")
        lines.append("")
    name, rule = addresses.headers("Slot")
    traced = analysis.scan.traced
    if traced:
        lines += ["## Traced stubs", "", f"| {name} | Stub | Export |", f"|{rule}|---|---|"]
        for rva, stub, target in traced[:MAX_REPORT_ROWS]:
            lines.append(f"| {addresses.cells(rva)} | {stub:#x} | {target:#x} |")
        if len(traced) > MAX_REPORT_ROWS:
            lines.append(f"\n{len(traced) - MAX_REPORT_ROWS} more traced stubs are not shown.")
        lines.append("")
    unresolved = analysis.unresolved
    if unresolved:
        lines += [f"{_plural(len(unresolved), 'slot')} inside runs match no export:", ""]
        for rva, value in unresolved[:MAX_REPORT_ROWS]:
            lines.append(f"- {addresses.inline(rva)}: {value:#x}")
        if len(unresolved) > MAX_REPORT_ROWS:
            lines.append(f"\n{len(unresolved) - MAX_REPORT_ROWS} more unresolved slots are not shown.")
        lines.append("")
    if analysis.disagreements:
        lines += [
            "## Import directory disagreements",
            "",
            "The import directory in memory names another function than the slot's value; the directory was followed.",
            "",
            f"| {name} | Import directory | Slot value |",
            f"|{rule}|---|---|",
        ]
        for item in analysis.disagreements[:MAX_REPORT_ROWS]:
            lines.append(
                f"| {addresses.cells(item.rva)} | {escape_markdown(_name(item.directory))} | "
                f"{escape_markdown(_name(item.scan))} ({item.value:#x}) |"
            )
        if len(analysis.disagreements) > MAX_REPORT_ROWS:
            lines.append(f"\n{len(analysis.disagreements) - MAX_REPORT_ROWS} more disagreements are not shown.")
        lines.append("")
    if analysis.delay:
        iat_name, iat_rule = addresses.headers("IAT")
        lines += [
            "## Delay-load imports",
            "",
            f"| DLL | {iat_name} | Slots | Bound | Result |",
            f"|---|{iat_rule}|---|---|---|",
        ]
        for item in analysis.delay:
            lines.append(
                f"| {escape_markdown(_name(item.module))} | {addresses.cells(item.iat_rva)} | {item.slots} | {item.bound} | "
                f"{escape_markdown(item.action)}: {escape_markdown(item.detail)} |"
            )
        lines.append("")
    if analysis.rejected:
        lines += ["## Rejected candidates", "", f"| {name} | Candidate | Value | Reason |", f"|{rule}|---|---|---|"]
        for slot in analysis.rejected[:MAX_REPORT_ROWS]:
            lines.append(
                f"| {addresses.cells(slot.rva)} | {escape_markdown(_name(slot.display_name))} | {slot.value:#x} | "
                f"{escape_markdown(slot.reason)} |"
            )
        if len(analysis.rejected) > MAX_REPORT_ROWS:
            lines.append(f"\n{len(analysis.rejected) - MAX_REPORT_ROWS} more rejected candidates are not shown.")
        lines.append("")
    if analysis.notes:
        lines += ["## Notes", ""]
        lines += [f"- {escape_markdown(note)}" for note in analysis.notes]
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + "\n"


def render_scan_text(scan: ScanInput, *, title: str = "IAT scan", view_base: Optional[int] = None) -> str:
    analysis = _as_analysis(scan)
    addresses = _Addresses(analysis.image_base, view_base, None)
    lines = [_plain(title), _scan_summary(analysis)]
    lines += [f"{_plain(label)}: {_plain(value)}" for label, value in analysis.inputs]
    if not analysis.entries:
        lines.append("No IAT slots were found. Likely causes:")
        lines += [f"  - {hint}" for hint in NOTHING_FOUND_HINTS]
    by_rva = _EntriesByRva(analysis.entries)
    runs = analysis.runs
    for index, run in enumerate(runs[:MAX_REPORT_ROWS], 1):
        # Like the Markdown report: the slots imported from the run, not the raw hits.
        inside = by_rva.inside(run.start_rva, run.end_rva)
        lines.append(
            f"run {index}: {addresses.plain(run.start_rva)}-{addresses.plain(run.end_rva)}, "
            f"{_plural(len(inside), 'slot')}"
        )
    if len(runs) > MAX_REPORT_ROWS:
        lines.append(f"{len(runs) - MAX_REPORT_ROWS} more runs are not shown.")
    entries = analysis.entries
    for entry in entries[:MAX_REPORT_ROWS]:
        lines.append(
            f"  {addresses.plain(entry.rva)} {_plain(_name(entry.module))}!{_plain(_name(entry.name))}"
            f" [{SOURCE_LABELS.get(entry.source, entry.source)}]"
        )
    _more(lines, len(entries))
    traced = analysis.scan.traced
    for rva, stub, target in traced[:MAX_REPORT_ROWS]:
        lines.append(f"traced {addresses.plain(rva)}: stub {stub:#x} -> {target:#x}")
    _more(lines, len(traced))
    for rva, value in analysis.unresolved[:MAX_REPORT_ROWS]:
        lines.append(f"unresolved {addresses.plain(rva)}: {value:#x}")
    _more(lines, len(analysis.unresolved))
    for slot in analysis.rejected[:MAX_REPORT_ROWS]:
        lines.append(f"rejected {addresses.plain(slot.rva)} {_plain(_name(slot.display_name))}: {_plain(slot.reason)}")
    _more(lines, len(analysis.rejected))
    for item in analysis.disagreements[:MAX_REPORT_ROWS]:
        lines.append(
            f"disagreement {addresses.plain(item.rva)}: import directory {_plain(_name(item.directory))}, "
            f"slot value {_plain(_name(item.scan))} ({item.value:#x})"
        )
    _more(lines, len(analysis.disagreements))
    for item in analysis.delay:
        lines.append(
            f"delay-load {_plain(_name(item.module))} at {addresses.plain(item.iat_rva)}: {item.action} ({_plain(item.detail)})"
        )
    lines += [f"note: {_plain(note)}" for note in analysis.notes]
    return "\n".join(lines) + "\n"


def _section_rows(header: PEHeader) -> list[tuple[str, str, str, str, str, str]]:
    return [
        (
            section.name,
            f"{section.vaddr:#x}",
            f"{section.vsize:#x}",
            f"{section.raw_offset:#x}",
            f"{section.raw_size:#x}",
            section_flags(section.characteristics),
        )
        for section in header.sections
    ]


def _status(result: RebuildResult) -> str:
    if result.import_table is not None:
        return ""
    if result.import_problem:
        return f"**Imports were NOT rebuilt:** {result.import_problem}."
    return "**Imports were not rebuilt:** the import directory was kept as it is in the memory image."


def _fixup_lines(result: RebuildResult) -> list[str]:
    lines = []
    relocations = result.relocations
    if relocations.present:
        if result.relocations_stripped:
            state = "removed"
        elif result.inferred_base is not None:
            state = f"kept (they describe the image loaded at {result.inferred_base:#x})"
        else:
            state = "unusable" if relocations.broken else "kept"
        entries = "1 entry" if relocations.entries == 1 else f"{relocations.entries} entries"
        lines.append(
            f"Base relocations: {state} ({_plural(relocations.blocks, 'block')}, {entries}"
            + (f", in {', '.join(relocations.sections)}" if relocations.sections else "")
            + ")"
        )
    elif result.relocations_stripped:
        lines.append("Base relocations: none; the file is marked as having its relocations stripped")
    if result.tls.callbacks:
        callbacks = ", ".join(
            f"{callback.address:#x} ({callback.section or 'outside the image'})" for callback in result.tls.callbacks
        )
        if result.tls.truncated:
            read = len(result.tls.callbacks)
            callbacks += f" and more (at least {read + 1}; only the first {read} were read)"
        removed = f"at least {len(result.tls_removed) + 1}" if result.tls.truncated else f"{len(result.tls_removed)}"
        lines.append(f"TLS callbacks: {callbacks}" + (f"; {removed} removed" if result.tls_removed else ""))
    config = result.load_config
    if config.present:
        parts = []
        if config.cookie_value is not None:
            parts.append(
                "security cookie reset to its default" if result.cookie_reset else f"security cookie {config.cookie_value:#x}"
            )
        if config.guard_flags is not None:
            parts.append(f"GuardFlags {config.guard_flags:#x}")
        for slot in config.cfg_slots:
            state = "restored" if slot.label in result.cfg_restored else ("run-time address" if not slot.in_image else "in image")
            parts.append(f"{slot.label} {slot.value:#x} ({state})")
        if parts:
            lines.append("Load config: " + "; ".join(parts))
    if result.overlay_size:
        lines.append(f"Overlay: {result.overlay_size:#x} bytes of the original file were appended")
    if result.directories_filled:
        lines.append(f"Taken from the headers on disk: {', '.join(result.directories_filled)}")
    if result.lookup_values_restored:
        lines.append(f"IAT: {_plural(result.lookup_values_restored, 'slot')} reset to their lookup values")
    return lines


def render_rebuild_markdown(
    result: RebuildResult,
    *,
    title: str = "Rebuilt PE",
    output_path: Optional[str] = None,
    link: Optional[LinkFunction] = None,
    view_base: Optional[int] = None,
) -> str:
    header = result.header
    lines = [f"# {escape_markdown(title)}", ""]
    status = _status(result)
    if status:
        lines += [escape_markdown(status).replace("\\*\\*", "**"), ""]
    if output_path:
        lines.append(f"Written to {escape_markdown(output_path)} ({len(result.data):#x} bytes).")
    else:
        lines.append(f"{len(result.data):#x} bytes.")
    lines.append("")
    lines += _inputs_markdown(result.inputs)
    entry = f"- Entry point: RVA {result.entry_point:#x} (VA {result.image_base + result.entry_point:#x})"
    if result.entry_point_source:
        entry += f", {escape_markdown(result.entry_point_source)}"
    lines += [
        "## Result",
        "",
        f"- Machine: {escape_markdown(header.machine_name)}, {'PE32+' if header.is_pe32_plus else 'PE32'}",
        f"- ImageBase: {result.image_base:#x}",
        entry,
        f"- SizeOfImage: {header.size_of_image:#x}, SizeOfHeaders: {header.size_of_headers:#x}",
    ]
    lines += [f"- {escape_markdown(line)}" for line in _fixup_lines(result)]
    lines += [
        "",
        "## Sections",
        "",
        "| Section | RVA | Virtual size | File offset | File size | Access |",
        "|---|---|---|---|---|---|",
    ]
    for name, rva, vsize, offset, size, flags in _section_rows(header):
        lines.append(f"| {escape_markdown(name)} | {rva} | {vsize} | {offset} | {size} | {flags} |")
    imports = result.imports
    lines += ["", "## Imports", ""]
    if imports:
        sources = ", ".join(f"{count} {label}" for label, count in source_counts(imports))
        lines += [
            f"Imports rebuilt: {_plural(len(imports), 'function')} from {_plural(len(module_counts(imports)), 'module')}.",
            "",
            f"Sources: {sources}.",
            "",
            "| Module | Functions |",
            "|---|---|",
        ]
        for module, count in module_counts(imports):
            lines.append(f"| {escape_markdown(_name(module))} | {count} |")
    else:
        lines.append("The import directory was not rebuilt.")
    rows = _problem_rows(result)
    if rows:
        addresses = _Addresses(result.image_base, view_base, link)
        name, rule = addresses.headers("Slot")
        lines += ["", f"| {name} | Candidate | Problem |", f"|{rule}|---|---|"]
        for rva, candidate, problem in rows[:MAX_REPORT_ROWS]:
            lines.append(f"| {addresses.cells(rva)} | {escape_markdown(_name(candidate))} | {escape_markdown(problem)} |")
        if len(rows) > MAX_REPORT_ROWS:
            lines.append(f"\n{len(rows) - MAX_REPORT_ROWS} more slots are not shown.")
    if result.warnings:
        lines += ["", "## Notes", ""]
        lines += [f"- {escape_markdown(note)}" for note in result.warnings]
    return "\n".join(lines) + "\n"


def _problem_rows(result: RebuildResult) -> list[tuple[int, str, str]]:
    """``(rva, candidate, problem)`` of the rejected and unresolved slots."""
    analysis = result.analysis
    if analysis is None:
        return []
    rows = [(slot.rva, slot.display_name, slot.reason) for slot in analysis.rejected]
    rows += [(rva, f"{value:#x}", "matches no export") for rva, value in analysis.unresolved]
    return sorted(rows)


def render_rebuild_text(
    result: RebuildResult,
    *,
    title: str = "Rebuilt PE",
    output_path: Optional[str] = None,
    view_base: Optional[int] = None,
) -> str:
    header = result.header
    lines = [_plain(title)]
    status = _status(result)
    if status:
        lines.append(_plain(status.replace("**", "")))
    if output_path:
        lines.append(f"written to {_plain(output_path)} ({len(result.data):#x} bytes)")
    lines += [f"{_plain(label)}: {_plain(value)}" for label, value in result.inputs]
    lines.append(
        f"ImageBase {result.image_base:#x}, entry point RVA {result.entry_point:#x}"
        + (f" ({_plain(result.entry_point_source)})" if result.entry_point_source else "")
        + f", SizeOfImage {header.size_of_image:#x}"
    )
    lines += [_plain(line) for line in _fixup_lines(result)]
    for name, rva, vsize, offset, size, flags in _section_rows(header):
        lines.append(f"  {_plain(name):<8} rva {rva} vsize {vsize} raw {offset}+{size} {flags}")
    for module, count in module_counts(result.imports):
        lines.append(f"  imports {_plain(_name(module))}: {count}")
    addresses = _Addresses(result.image_base, view_base, None)
    rows = _problem_rows(result)
    for rva, candidate, problem in rows[:MAX_REPORT_ROWS]:
        lines.append(f"not imported {addresses.plain(rva)} {_plain(_name(candidate))}: {_plain(problem)}")
    _more(lines, len(rows))
    lines += [f"note: {_plain(note)}" for note in result.warnings]
    return "\n".join(lines) + "\n"
