"""Pure-Python core of PE Rebuilder (standard library only, no Binary Ninja imports).

Modules:

* :mod:`.pe_parser` - PE headers and section table
* :mod:`.layout` - memory layout <-> file layout
* :mod:`.iat_scan` - find IAT slots in a memory image
* :mod:`.trampoline` - follow API redirection stubs to their exports
* :mod:`.directories` - the import and delay-load directories of a memory image
* :mod:`.iat_analysis` - decide which slots are imported (all evidence combined)
* :mod:`.code_refs` - byte-pattern searches in code (slot references, thunks)
* :mod:`.import_builder` - build and parse import directories
* :mod:`.fixups` - relocations, TLS callbacks and load config state
* :mod:`.writer` - assemble a PE file (headers, layout, checksum)
* :mod:`.overlay` - the overlay of a PE file
* :mod:`.exports` / :mod:`.module_map` / :mod:`.apiset` - where exported functions live
* :mod:`.overrides` - hand-made import corrections
* :mod:`.rebuild` - the whole dump-to-file pipeline
"""

from __future__ import annotations

from .apiset import api_set_key, parse_api_set_schema, parse_api_set_section
from .directories import DelayDescriptor, DirectoryImports, read_delay_directory, read_import_directory
from .errors import BuildError, Cancelled, LayoutError, ParseError, PERebuilderError, ScanError
from .exports import (
    ExportIndex,
    ModuleExports,
    build_export_index,
    build_export_map,
    parse_export_directory,
    parse_exports,
    parse_exports_from_memory,
)
from .fixups import analyze_relocations, read_load_config, read_tls
from .iat_analysis import AnalysisOptions, IATAnalysis, analyze_iat
from .iat_scan import IATEntry, IATRun, IATScanResult, find_iat_runs, scan_iat
from .import_builder import ImportTable, build_import_directory, build_import_table, parse_imports
from .layout import map_pe, unmap_pe, unmap_sections
from .module_map import ModuleSpec, dump_module_map, parse_module_map
from .overlay import Overlay, append_overlay, find_overlay
from .overrides import ImportOverrides, dump_import_overrides, parse_import_overrides
from .pe_parser import DataDirectory, PEHeader, Section, parse_pe_header
from .rebuild import RebuildOptions, RebuildResult, rebuild_pe
from .trampoline import follow_stub, trace_stub
from .writer import next_section_rva, write_pe

__all__ = [
    "AnalysisOptions",
    "BuildError",
    "Cancelled",
    "DataDirectory",
    "DelayDescriptor",
    "DirectoryImports",
    "ExportIndex",
    "IATAnalysis",
    "IATEntry",
    "IATRun",
    "IATScanResult",
    "ImportOverrides",
    "ImportTable",
    "LayoutError",
    "ModuleExports",
    "ModuleSpec",
    "Overlay",
    "PEHeader",
    "PERebuilderError",
    "ParseError",
    "RebuildOptions",
    "RebuildResult",
    "ScanError",
    "Section",
    "analyze_iat",
    "analyze_relocations",
    "api_set_key",
    "append_overlay",
    "build_export_index",
    "build_export_map",
    "build_import_directory",
    "build_import_table",
    "dump_import_overrides",
    "dump_module_map",
    "find_iat_runs",
    "find_overlay",
    "follow_stub",
    "map_pe",
    "next_section_rva",
    "parse_api_set_schema",
    "parse_api_set_section",
    "parse_export_directory",
    "parse_exports",
    "parse_exports_from_memory",
    "parse_import_overrides",
    "parse_imports",
    "parse_module_map",
    "parse_pe_header",
    "read_delay_directory",
    "read_import_directory",
    "read_load_config",
    "read_tls",
    "rebuild_pe",
    "scan_iat",
    "trace_stub",
    "unmap_pe",
    "unmap_sections",
    "write_pe",
]
