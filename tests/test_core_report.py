from __future__ import annotations

import os
import struct

import pytest

from _scenario import make_process
from pe_rebuilder.core import report
from pe_rebuilder.core.iat_scan import IATRun, IATScanResult, find_iat_runs
from pe_rebuilder.core.models import IATEntry
from pe_rebuilder.core.rebuild import RebuildOptions, rebuild_pe
from pe_rebuilder.core.report import (
    escape_markdown,
    module_counts,
    render_rebuild_markdown,
    render_rebuild_text,
    render_scan_markdown,
    render_scan_text,
    section_flags,
)


def test_escape_markdown():
    assert escape_markdown("a|b*c_d`e[f]<g>#h~i\\j") == "a\\|b\\*c\\_d\\`e\\[f\\]\\<g\\>\\#h\\~i\\\\j"
    assert escape_markdown("line\nbreak\ttab\r") == "line break tab "
    assert escape_markdown("\x01\x7f\x85\udc80ok") == "\ufffd\ufffd\ufffd\ufffdok"
    assert escape_markdown(12) == "12"


def test_module_counts_and_flags():
    entries = [IATEntry(8, "b.dll", "x"), IATEntry(16, "A.dll", "y"), IATEntry(24, "a.DLL", "z")]
    assert module_counts(entries) == [("A.dll", 2), ("b.dll", 1)]
    assert section_flags(0xE0000020) == "rwx"
    assert section_flags(0x40000040) == "r--"
    assert section_flags(0) == "---"


def test_scan_reports():
    process = make_process()
    scan = find_iat_runs(process.image, process.module_exports(), process.main_base)
    markdown = render_scan_markdown(scan, title="Scan | 1")
    assert markdown.startswith("# Scan \\| 1\n")
    assert "5 IAT slots in 1 run from 2 modules." in markdown
    assert "| 1 | 0x" in markdown and "KERNEL32.dll, USER32.dll" in markdown
    for rva, (module, name) in process.expected.items():
        assert f"| {process.main_base + rva:#x} | {module} | {name} |" in markdown
    text = render_scan_text(scan, title="Scan")
    assert "run 1:" in text and "KERNEL32.dll!HeapAlloc" in text
    assert render_scan_markdown(scan) == render_scan_markdown(scan)  # deterministic


def test_scan_report_edge_cases(monkeypatch):
    empty = IATScanResult(8, 0x1000, ())
    assert "No IAT slots were found." in render_scan_markdown(empty)
    assert "0 IAT slots in 0 runs from 0 modules" in render_scan_text(empty)
    entries = tuple(IATEntry(0x100 + 8 * index, "k.dll", f"F{index}") for index in range(5))
    scan = IATScanResult(8, 0x1000, (IATRun(0x100, 0x128, entries, ((0x130, 0xDEAD),)),))
    monkeypatch.setattr(report, "MAX_REPORT_ROWS", 2)
    markdown = render_scan_markdown(scan)
    assert "3 more slots are not shown." in markdown
    assert "1 slot inside runs match no export" in markdown and "- 0x1130: 0xdead" in markdown
    assert "unresolved 0x1130: 0xdead" in render_scan_text(scan)


def test_rebuild_reports():
    process = make_process()
    result = rebuild_pe(process.image, process.module_exports(), process.main_base)
    markdown = render_rebuild_markdown(result, title="Rebuilt", output_path="C:/out/x_rebuilt.exe")
    assert "Written to C:/out/x\\_rebuilt.exe" in markdown
    assert "- Machine: x86-64, PE32+" in markdown
    assert f"- ImageBase: {process.main_base:#x}" in markdown
    assert "| .imports | 0x" in markdown and "| r-- |" in markdown
    assert "Imports rebuilt: 5 functions from 2 modules." in markdown
    assert "| KERNEL32.dll | 3 |" in markdown and "| USER32.dll | 2 |" in markdown
    text = render_rebuild_text(result, title="Rebuilt", output_path="out.exe")
    assert "written to out.exe" in text and "imports KERNEL32.dll: 3" in text
    plain = rebuild_pe(process.image, None, process.main_base, options=RebuildOptions(rebuild_imports=True))
    markdown = render_rebuild_markdown(plain)
    assert "The import directory was not rebuilt." in markdown
    assert "## Notes" in markdown and "no module exports" in markdown
    assert "note: no module exports" in render_rebuild_text(plain)
    assert f"{len(plain.data):#x} bytes." in markdown


@pytest.mark.parametrize("pe32_plus", [False])
def test_rebuild_report_for_pe32(pe32_plus):
    process = make_process(pe32_plus=pe32_plus)
    result = rebuild_pe(process.image, process.module_exports(), process.main_base)
    assert "- Machine: x86, PE32" in render_rebuild_markdown(result)


def _link(address):
    return f"binaryninja://?expr={address:#x}"


def test_analysis_report_with_inputs_links_and_two_bases():
    from dataclasses import replace as dc_replace

    from pe_rebuilder.core.iat_analysis import analyze_iat
    from pe_rebuilder.core.pe_parser import parse_pe_header as parse

    process = make_process()
    analysis = analyze_iat(process.image, parse(process.image), process.module_exports(), process.main_base)
    analysis = dc_replace(analysis, inputs=(("Export source", "the debugger (3 modules)"), ("Settings", "defaults")))
    first = min(process.expected)
    markdown = render_scan_markdown(analysis, title="Scan", link=_link, view_base=0)
    assert "## Inputs" in markdown and "- Export source: the debugger (3 modules)" in markdown
    assert f"View addresses start at 0x0; the module was loaded at {process.main_base:#x}" in markdown
    assert "| View address | Process address | Module | Function | Source |" in markdown
    assert f"| [{first:#x}]({_link(first)}) | {process.main_base + first:#x} | KERNEL32.dll | CreateFileW | exact |" in markdown
    assert "Sources: 5 exact." in markdown
    text = render_scan_text(analysis, title="Scan", view_base=0)
    assert f"{first:#x} (process {process.main_base + first:#x}) KERNEL32.dll!CreateFileW [exact]" in text
    assert "Export source: the debugger (3 modules)" in text
    same = render_scan_markdown(analysis, link=_link, view_base=process.main_base)
    assert "View address" not in same and f"[{process.main_base + first:#x}]" in same
    assert render_scan_markdown(analysis) == render_scan_markdown(analysis)


def test_nothing_found_explains_why():
    from pe_rebuilder.core.iat_analysis import IATAnalysis

    empty = IATAnalysis(image_base=0x140000000, pointer_size=8, scan=IATScanResult(8, 0x140000000, ()),
                        export_modules=2, export_count=10)
    markdown = render_scan_markdown(empty)
    assert "No IAT slots were found." in markdown
    assert "scanned as loaded at 0x140000000, against 10 exports of 2 modules" in markdown
    assert "Likely causes:" in markdown and "Set Module Base" in markdown
    from pe_rebuilder.core.directories import DirectoryImports

    damaged = IATAnalysis(image_base=0, pointer_size=8, scan=IATScanResult(8, 0, ()), directory=DirectoryImports(True))
    assert "present but not usable" in render_scan_markdown(damaged)
    text = render_scan_text(empty)
    assert "No IAT slots were found. Likely causes:" in text and "  - the module base is wrong" in text


def test_traced_rejected_delay_and_disagreement_sections():
    from pe_rebuilder.core.iat_analysis import DelayOutcome, Disagreement, IATAnalysis, RejectedSlot

    traced = IATEntry(0x2008, "k.dll", "G", address=0x5000, source="traced")
    run = IATRun(0x2000, 0x2010, (IATEntry(0x2000, "k.dll", "F"), traced), (), ((0x2008, 0x5000, 0x7000),))
    analysis = IATAnalysis(
        image_base=0x1000,
        pointer_size=8,
        scan=IATScanResult(8, 0x1000, (run,)),
        entries=run.entries,
        unresolved=((0x2018, 0xBAD),),
        rejected=(RejectedSlot(0x3000, 0x7100, "k.dll", "H", "isolated slot | no refs"), RejectedSlot(0x3008, 0, "", "", "dropped")),
        disagreements=(Disagreement(0x2000, "k.dll!F", "n.dll!X", 0x7200),),
        delay=(DelayOutcome("WINHTTP.dll", 0x4000, 3, 2, "delayed", "2 bound slot(s) reset"),),
        notes=("a note",),
    )
    markdown = render_scan_markdown(analysis)
    assert "Sources: 1 exact, 1 traced stub." in markdown
    assert "## Traced stubs" in markdown and "| 0x3008 | 0x5000 | 0x7000 |" in markdown
    assert "## Rejected candidates" in markdown and "isolated slot \\| no refs" in markdown and "| 0x4008 | ? |" in markdown
    assert "## Delay-load imports" in markdown and "| WINHTTP.dll | 0x5000 | 3 | 2 | delayed: 2 bound slot(s) reset |" in markdown
    assert "## Import directory disagreements" in markdown and "n.dll!X (0x7200)" in markdown
    assert "1 slot inside runs match no export" in markdown and "## Notes" in markdown
    text = render_scan_text(analysis)
    for expected in ("traced 0x3008: stub 0x5000 -> 0x7000", "rejected 0x4000 k.dll!H", "delay-load WINHTTP.dll at 0x5000: delayed",
                     "unresolved 0x3018: 0xbad", "note: a note"):
        assert expected in text


def test_every_cut_markdown_scan_section_says_how_many_rows_are_not_shown(monkeypatch):
    from pe_rebuilder.core.iat_analysis import Disagreement, IATAnalysis, RejectedSlot

    traced = IATEntry(0x2008, "k.dll", "G", address=0x5000, source="traced")
    run = IATRun(0x2000, 0x2010, (IATEntry(0x2000, "k.dll", "F"), traced), (), ((0x2008, 0x5000, 0x7000),) * 3)
    analysis = IATAnalysis(
        image_base=0x1000,
        pointer_size=8,
        scan=IATScanResult(8, 0x1000, (run,)),
        entries=run.entries,
        unresolved=((0x2018, 0xBAD),) * 4,
        rejected=(RejectedSlot(0x3000, 0x7100, "k.dll", "H", "isolated"),) * 5,
        disagreements=(Disagreement(0x2000, "k.dll!F", "n.dll!X", 0x7200),) * 6,
    )
    monkeypatch.setattr(report, "MAX_REPORT_ROWS", 1)
    markdown = render_scan_markdown(analysis)
    for expected in (
        "2 more traced stubs are not shown.",
        "3 more unresolved slots are not shown.",
        "4 more rejected candidates are not shown.",
        "5 more disagreements are not shown.",
    ):
        assert expected in markdown
    monkeypatch.setattr(report, "MAX_REPORT_ROWS", 6)
    assert "not shown" not in render_scan_markdown(analysis)


def test_source_counts_keep_a_fixed_order():
    entries = [IATEntry(8, "a", "x", source="override"), IATEntry(16, "a", "y", source="scan"),
               IATEntry(24, "a", "z", source="custom"), IATEntry(32, "a", "w", source="scan")]
    assert report.source_counts(entries) == [("exact", 2), ("override", 1), ("custom", 1)]


def test_rebuild_report_status_inputs_and_fixups():
    from dataclasses import replace as dc_replace

    from pe_rebuilder.core.fixups import LoadConfigReport, PointerSlot, RelocationReport, TlsCallback, TlsReport

    process = make_process()
    plain = rebuild_pe(process.image, None, process.main_base, oep_source="picked here", inputs=(("Module", "x.exe"),))
    markdown = render_rebuild_markdown(plain)
    assert markdown.splitlines()[2].startswith("**Imports were NOT rebuilt:** no module exports were given")
    assert "## Inputs" in markdown and "- Module: x.exe" in markdown and ", picked here" in markdown
    text = render_rebuild_text(plain)
    assert text.splitlines()[1].startswith("Imports were NOT rebuilt: no module exports") and "Module: x.exe" in text
    dump = rebuild_pe(process.image, None, process.main_base, options=RebuildOptions(rebuild_imports=False))
    assert "**Imports were not rebuilt:** the import directory was kept" in render_rebuild_markdown(dump)
    rebuilt = rebuild_pe(process.image, process.module_exports(), process.main_base)
    assert "Imports were" not in render_rebuild_markdown(rebuilt) and "Sources: 5 exact." in render_rebuild_markdown(rebuilt)
    decorated = dc_replace(
        rebuilt,
        relocations=RelocationReport(present=True, blocks=2, entries=1, sections=(".data",)),
        relocations_stripped=True,
        tls=TlsReport(True, 0x2000, (TlsCallback(0x2000, 0x401000, 0x1000, ".text"), TlsCallback(0x2008, 0x9000, None, ""))),
        tls_removed=(TlsCallback(0x2008, 0x9000, None, ""),),
        load_config=LoadConfigReport(
            True, 0x94, 0x3040, 0x1234, 0x2B992DDFA232, 0x100,
            (PointerSlot("GuardCFCheckFunctionPointer", "check", 0x3000, 0x7FF0, False),
             PointerSlot("GuardCFDispatchFunctionPointer", "dispatch", 0x3008, 0x401000, True),
             PointerSlot("GuardXFGCheckFunctionPointer", "check", 0x3010, 0x7FF1, False)),
        ),
        cookie_reset=True,
        cfg_restored=("GuardCFCheckFunctionPointer",),
        overlay_size=0x10,
        directories_filled=("Export",),
        lookup_values_restored=3,
    )
    markdown = render_rebuild_markdown(decorated)
    for expected in (
        "- Base relocations: removed (2 blocks, 1 entry, in .data)",
        "- TLS callbacks: 0x401000 (.text), 0x9000 (outside the image); 1 removed",
        "security cookie reset to its default; GuardFlags 0x100; GuardCFCheckFunctionPointer 0x7ff0 (restored); "
        "GuardCFDispatchFunctionPointer 0x401000 (in image); GuardXFGCheckFunctionPointer 0x7ff1 (run-time address)",
        "- Overlay: 0x10 bytes of the original file were appended",
        "- Taken from the headers on disk: Export",
        "- IAT: 3 slots reset to their lookup values",
    ):
        assert expected in markdown, expected
    assert "Base relocations: removed" in render_rebuild_text(decorated)
    unused = dc_replace(rebuilt, relocations=RelocationReport(), relocations_stripped=True,
                        load_config=LoadConfigReport(True, cookie_value=5, cookie_default=6))
    markdown = render_rebuild_markdown(unused)
    assert "Base relocations: none; the file is marked" in markdown and "Load config: security cookie 0x5" in markdown
    entries = dc_replace(rebuilt, relocations=RelocationReport(present=True, blocks=1, entries=3, fatal=True))
    assert "Base relocations: unusable (1 block, 3 entries)" in render_rebuild_markdown(entries)


def test_run_rows_show_what_is_imported():
    from pe_rebuilder.core.iat_analysis import analyze_iat
    from pe_rebuilder.core.pe_parser import parse_pe_header as parse

    process = make_process(wipe_imports=False)
    image = bytearray(process.image)
    close = next(rva for rva, key in process.expected.items() if key[1] == "CloseHandle")
    struct.pack_into("<Q", image, close, process.addresses[("ntdll.dll", "NtClose")])  # a hook into ntdll
    analysis = analyze_iat(bytes(image), parse(bytes(image)), process.module_exports(), process.main_base)
    assert "ntdll.dll" in analysis.runs[0].modules  # the raw scan's guess
    markdown = render_scan_markdown(analysis)
    run_row = next(line for line in markdown.splitlines() if line.startswith("| 1 |"))
    assert run_row.endswith("| 5 | KERNEL32.dll, USER32.dll |")


def test_rebuild_report_sections():
    process = make_process()
    markdown = render_rebuild_markdown(rebuild_pe(process.image, process.module_exports(), process.main_base))
    headings = [line for line in markdown.splitlines() if line.startswith("## ")]
    assert headings == ["## Result", "## Sections", "## Imports"]


def test_rebuild_report_lists_rejected_and_unresolved_slots():
    process = make_process()
    image = bytearray(process.image)
    heap = next(rva for rva, key in process.expected.items() if key[1] == "HeapAlloc")
    struct.pack_into("<Q", image, heap, 0x7FFA0000BEEF)
    result = rebuild_pe(bytes(image), process.module_exports(), process.main_base,
                        options=RebuildOptions(trace_stubs=False))
    markdown = render_rebuild_markdown(result, link=_link, view_base=0)  # a Raw view: both addresses
    assert "| View address | Process address | Candidate | Problem |" in markdown
    assert (
        f"| [{heap:#x}]({_link(heap)}) | {process.main_base + heap:#x} | 0x7ffa0000beef | matches no export |"
        in markdown
    )
    single = render_rebuild_markdown(result, link=_link)  # a rebased view: one address
    assert "| Slot | Candidate | Problem |" in single
    assert f"| [{process.main_base + heap:#x}]({_link(process.main_base + heap)}) | 0x7ffa0000beef |" in single
    text = render_rebuild_text(result, view_base=0)
    assert f"not imported {heap:#x} (process {process.main_base + heap:#x}) 0x7ffa0000beef: matches no export" in text
    assert f"not imported {process.main_base + heap:#x} 0x7ffa0000beef" in render_rebuild_text(result)


def test_long_problem_tables_are_cut(monkeypatch):
    process = make_process()
    image = bytearray(process.image)
    heap = next(rva for rva, key in process.expected.items() if key[1] == "HeapAlloc")
    struct.pack_into("<Q", image, heap, 0x7FFA0000BEEF)
    result = rebuild_pe(bytes(image), process.module_exports(), process.main_base, options=RebuildOptions(trace_stubs=False))
    monkeypatch.setattr(report, "MAX_REPORT_ROWS", 0)
    assert "1 more slots are not shown." in render_rebuild_markdown(result)


def test_reports_of_many_runs_are_bounded():
    """20,000 two-slot runs (pairs of real export addresses in a data section):
    each run's slots are found by binary search, not by a walk over every
    entry, and the runs table and every plain-text section are cut."""
    import time

    from pe_rebuilder.core.iat_analysis import IATAnalysis, RejectedSlot

    runs = []
    for index in range(20000):
        start = 0x10000 + 0x20 * index
        entries = (IATEntry(start, "k.dll", f"A{index}"), IATEntry(start + 8, "u.dll", f"B{index}"))
        runs.append(IATRun(start, start + 0x10, entries, ((start + 0x18, 0xBAD),), ((start + 8, 0x5000, 0x7000),)))
    scan = IATScanResult(8, 0x140000000, tuple(runs))
    analysis = IATAnalysis(
        image_base=0x140000000,
        pointer_size=8,
        scan=scan,
        entries=tuple(scan.entries),
        unresolved=tuple(scan.unresolved),
        rejected=tuple(RejectedSlot(0x900000 + 8 * index, 1, "k.dll", "X", "isolated") for index in range(20000)),
    )
    started = time.monotonic()
    markdown = render_scan_markdown(analysis)
    text = render_scan_text(analysis)
    if os.environ.get("PE_REBUILDER_PERF"):
        assert time.monotonic() - started < 30
    limit = report.MAX_REPORT_ROWS
    assert f"{20000 - limit} more runs are not shown." in markdown and f"{20000 - limit} more runs are not shown." in text
    assert f"| {limit} | " in markdown and f"| {limit + 1} | " not in markdown
    assert "| 1 | 0x140010000 | 0x140010010 | 2 | k.dll, u.dll |" in markdown  # each run still shows its slots
    assert "run 1: 0x140010000-0x140010010, 2 slots" in text and f"run {limit + 1}:" not in text
    sections = 5  # runs, slots, traced, unresolved, rejected
    assert len(text.splitlines()) <= sections * (limit + 1) + 3
    assert text.count("... ") == 4 and f"... {40000 - limit} more" in text and f"... {20000 - limit} more" in text


def test_plain_text_rebuild_report_is_cut(monkeypatch):
    process = make_process()
    image = bytearray(process.image)
    heap = next(rva for rva, key in process.expected.items() if key[1] == "HeapAlloc")
    struct.pack_into("<Q", image, heap, 0x7FFA0000BEEF)
    result = rebuild_pe(bytes(image), process.module_exports(), process.main_base, options=RebuildOptions(trace_stubs=False))
    assert "not imported " in render_rebuild_text(result)
    monkeypatch.setattr(report, "MAX_REPORT_ROWS", 0)
    text = render_rebuild_text(result)
    assert "not imported " not in text and "... 1 more" in text


def test_every_scan_table_shows_both_addresses_in_a_raw_view():
    from pe_rebuilder.core.iat_analysis import DelayOutcome, Disagreement, IATAnalysis, RejectedSlot

    traced = IATEntry(0x2008, "k.dll", "G", address=0x5000, source="traced")
    run = IATRun(0x2000, 0x2010, (IATEntry(0x2000, "k.dll", "F"), traced), (), ((0x2008, 0x5000, 0x7000),))
    analysis = IATAnalysis(
        image_base=0x140000000,
        pointer_size=8,
        scan=IATScanResult(8, 0x140000000, (run,)),
        entries=run.entries[:1],  # the traced slot was dropped by an override
        unresolved=((0x2018, 0xBAD),),
        rejected=(RejectedSlot(0x3000, 0x7100, "k.dll", "H", "isolated"),),
        disagreements=(Disagreement(0x2000, "k.dll!F", "n.dll!X", 0x7200),),
        delay=(DelayOutcome("WINHTTP.dll", 0x4000, 3, 2, "delayed", "reset"),),
    )
    markdown = render_scan_markdown(analysis, view_base=0, link=lambda address: f"go:{address:#x}")
    assert "| [0x2008](go:0x2008) | 0x140002008 | 0x5000 | 0x7000 |" in markdown  # traced stubs
    assert "- [0x2018](go:0x2018) (process 0x140002018): 0xbad" in markdown  # unresolved
    assert "| [0x2000](go:0x2000) | 0x140002000 | k.dll!F | n.dll!X (0x7200) |" in markdown  # disagreements
    assert "| DLL | IAT View address | IAT Process address | Slots | Bound | Result |" in markdown
    assert "| WINHTTP.dll | [0x4000](go:0x4000) | 0x140004000 | 3 | 2 | delayed: reset |" in markdown
    assert "| [0x3000](go:0x3000) | 0x140003000 | k.dll!H | 0x7100 | isolated |" in markdown  # rejected
    assert markdown.count("| View address | Process address |") == 4  # slots, traced, disagreements, rejected
    # The Runs table carries both addresses too, like every other table.
    assert (
        "| Run | Start View address | Start Process address | End View address | End Process address "
        "| Slots | Modules |" in markdown
    )
    assert "|---|---|---|---|---|---|---|" in markdown
    assert "| 1 | [0x2000](go:0x2000) | 0x140002000 | [0x2010](go:0x2010) | 0x140002010 | 1 | k.dll |" in markdown
    single = render_scan_markdown(analysis)
    assert "| Run | Start | End | Slots | Modules |" in single and "|---|---|---|---|---|" in single
    assert "| 1 | 0x140002000 | 0x140002010 | 1 | k.dll |" in single
    assert "| Slot | Stub | Export |" in single and "| 0x140002008 | 0x5000 | 0x7000 |" in single
    assert "- 0x140002018: 0xbad" in single and "| DLL | IAT | Slots | Bound | Result |" in single
    text = render_scan_text(analysis, view_base=0)
    assert "run 1: 0x2000 (process 0x140002000)-0x2010 (process 0x140002010), 1 slot" in text  # what is imported
    assert "disagreement 0x2000 (process 0x140002000): import directory k.dll!F, slot value n.dll!X (0x7200)" in text
    assert "delay-load WINHTTP.dll at 0x4000 (process 0x140004000): delayed (reset)" in text
    assert "unresolved 0x2018 (process 0x140002018): 0xbad" in text
