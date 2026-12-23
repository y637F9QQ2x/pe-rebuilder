"""Glue between Binary Ninja and the pure core.

This module and ``plugin.py`` are the only places that touch Binary Ninja
objects.  Views are used through a small duck-typed surface: ``read``,
``start``, ``length``, ``view_type``, ``image_base``/``entry_point`` (when
present), ``parent_view``, ``file`` (``filename``, ``original_filename``,
``session_id``, ``raw``), metadata, symbols, comments and undo methods.  The
debugger is reached through ``binaryninja.debugger.DebuggerController`` when it
is available (``connected``, ``data``, ``modules``, ``ip``, ``memory_map``,
``get_reg_value``).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import struct
import tempfile
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterator, Optional, Sequence

import binaryninja

from .core.apiset import API_SET_PREFIXES, parse_api_set_schema, parse_api_set_section
from .core.constants import MAX_IMAGE_SIZE, PAGE_SIZE
from .core.directories import read_import_directory
from .core.errors import Cancelled, ParseError, PERebuilderError
from .core.fixups import infer_load_base
from .core.exports import (
    ExportIndex,
    ModuleExports,
    build_export_index,
    export_problems,
    module_key,
    parse_exports,
    parse_exports_from_memory,
)
from .core.iat_analysis import IATAnalysis, analyze_iat
from .core.models import IATEntry, parse_ordinal_name
from .core.module_map import (
    MAX_ALIASES,
    MAX_MODULE_MAP_SIZE,
    ModuleSpec,
    dump_module_map,
    module_spec_problem,
    parse_module_map,
)
from .core.overlay import find_overlay
from .core.overrides import ImportOverrides, parse_import_overrides
from .core.pe_parser import PEHeader, effective_raw_offset, parse_pe_header
from .core.rebuild import RebuildOptions, RebuildResult, fill_empty_directories, rebuild_pe, repair_header

__all__ = [
    "BASE_PENDING",
    "HEADER_AUTO",
    "HEADER_DISK",
    "HEADER_MEMORY",
    "LOGGER_NAME",
    "METADATA_VERSION",
    "MODULE_MAP_KEY",
    "MODULE_OVERRIDES_FORMAT",
    "MODULE_OVERRIDES_KEY",
    "NO_EXPORTS_MESSAGE",
    "OVERRIDES_KEY",
    "STATE_FORMAT",
    "STATE_KEY",
    "AdapterError",
    "AnnotationResult",
    "ExportCollection",
    "ImageSource",
    "LoadedModule",
    "address_source",
    "annotate_iat",
    "annotate_slots",
    "clear_overrides",
    "collect_exports",
    "debugger_controller",
    "debugger_ip",
    "debugger_modules",
    "default_output_name",
    "dump_image",
    "export_source_available",
    "exports_from_module_map",
    "exports_from_module_map_text",
    "exports_from_process",
    "get_logger",
    "has_overrides",
    "image_source",
    "import_directory_usable",
    "is_own_module",
    "last_scan",
    "last_scan_module",
    "load_base_choices",
    "load_state",
    "load_text",
    "looks_like_pe",
    "module_map_from_debugger",
    "module_map_report",
    "module_source",
    "overridden_modules",
    "overrides_for",
    "read_header",
    "read_memory",
    "rebuild_view",
    "remember_scan",
    "save_state",
    "scan_view",
    "session_lock",
    "source_containing",
    "store_overrides",
    "store_text",
    "stored_oep",
    "stored_overrides",
    "write_output",
]

LOGGER_NAME = "PE Rebuilder"
STATE_KEY = "pe_rebuilder.state"
MODULE_MAP_KEY = "pe_rebuilder.module_map"
OVERRIDES_KEY = "pe_rebuilder.overrides"
MODULE_OVERRIDES_KEY = "pe_rebuilder.module_overrides"
READ_CHUNK = 0x10000
MAX_DLL_FILE_SIZE = 256 * 1024 * 1024
MAX_API_SET_SIZE = 4 * 1024 * 1024
MAX_LISTED_MODULES = 12
MAX_REMEMBERED_SCANS = 16
HEADER_AUTO = "auto"
HEADER_MEMORY = "memory"
HEADER_DISK = "disk"
NO_EXPORTS_MESSAGE = (
    "No export information: connect the debugger, or load a module map with PE Rebuilder > Load Module Map..."
)

ProgressCallback = Callable[[str], None]
CancelCallback = Callable[[], bool]

_LOGGERS: dict[int, Any] = {}
_LOGGERS_GUARD = threading.Lock()
_SESSION_LOCKS: dict[int, threading.Lock] = {}
_SESSION_LOCKS_GUARD = threading.Lock()
_LAST_SCANS: dict[int, tuple[IATAnalysis, int, str]] = {}


class AdapterError(PERebuilderError):
    """The view or the environment does not allow the requested operation."""


@dataclass(frozen=True)
class LoadedModule:
    """A module of the debugged (or mapped) process."""

    name: str
    base: int
    size: int = 0
    path: str = ""


@dataclass(frozen=True)
class ImageSource:
    """Where the memory image of the module to rebuild can be read.

    ``read_address`` is the address of the image's first byte in ``view``;
    ``load_base`` the address the module was loaded at in its process (they
    differ for a dump opened as a Raw view).  ``view_base`` is the address of
    the image's first byte in the view the command was run from, when that
    view shows this module (it differs from the process address when the view
    is not rebased); None when the module is not the view's own.  ``kind`` is
    ``"view"`` (the module of the view), ``"module"`` (another module of the
    debugged process) or ``"address"`` (a PE image at a given address).
    ``base_origin`` says where ``load_base`` came from, when that is worth
    reporting.
    """

    view: Any
    read_address: int
    load_base: int
    size_hint: int = 0
    live: bool = False
    modules: tuple[LoadedModule, ...] = ()
    view_base: Optional[int] = None
    name: str = ""
    kind: str = "view"
    notes: tuple[str, ...] = ()
    base_set_by_hand: bool = False
    base_origin: str = ""

    @property
    def annotation_base(self) -> int:
        return self.read_address if self.view_base is None else self.view_base


@dataclass
class ExportCollection:
    exports: dict[str, dict[int, str]] = field(default_factory=dict)
    modules: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    index: ExportIndex = field(default_factory=ExportIndex)
    source: str = "none"
    api_sets: str = ""


@dataclass(frozen=True)
class AnnotationResult:
    named: int = 0
    symbols_replaced: int = 0
    comments_kept: int = 0
    total: int = 0
    """Number of slots that were to be named."""
    cancelled: bool = False
    """True when the command was cancelled before every slot was named; the
    slots named until then are kept (one undo step)."""


# --------------------------------------------------------------------- logging


class _ModuleLogger:
    """Fallback that prefixes messages and uses the module-level log functions."""

    def _emit(self, name: str, message: str) -> None:
        func = getattr(binaryninja, name, None)
        if callable(func):
            func(f"[{LOGGER_NAME}] {message}")

    def log_debug(self, message: str) -> None:
        self._emit("log_debug", message)

    def log_info(self, message: str) -> None:
        self._emit("log_info", message)

    def log_warn(self, message: str) -> None:
        self._emit("log_warn", message)

    def log_error(self, message: str) -> None:
        self._emit("log_error", message)


def bn_text(text: object) -> str:
    """``text`` made safe for Binary Ninja's string APIs, which encode strictly
    as UTF-8: a byte that names decode with ``surrogateescape`` becomes
    ``\\xNN`` and any other lone surrogate U+FFFD."""
    value = str(text)
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        pass
    out = []
    for char in value:
        code = ord(char)
        if 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif 0xD800 <= code <= 0xDFFF:
            out.append("\ufffd")
        else:
            out.append(char)
    return "".join(out)


class _SafeLogger:
    """Passes every message through :func:`bn_text`, so that a name with a
    non-UTF-8 byte never makes logging raise."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def log_debug(self, message: str) -> None:
        self.inner.log_debug(bn_text(message))

    def log_info(self, message: str) -> None:
        self.inner.log_info(bn_text(message))

    def log_warn(self, message: str) -> None:
        self.inner.log_warn(bn_text(message))

    def log_error(self, message: str) -> None:
        self.inner.log_error(bn_text(message))


def _session_id(bv: Any) -> int:
    try:
        value = bv.file.session_id
    except Exception:
        return 0
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def get_logger(bv: Any = None) -> Any:
    """Per-session ``binaryninja.log.Logger`` named "PE Rebuilder" (cached)."""
    session = _session_id(bv) if bv is not None else 0
    with _LOGGERS_GUARD:
        cached = _LOGGERS.get(session)
        if cached is not None:
            return cached
        try:
            from binaryninja.log import Logger

            logger: Any = Logger(session, LOGGER_NAME)
        except Exception:
            logger = _ModuleLogger()
        safe = _SafeLogger(logger)
        _LOGGERS[session] = safe
        return safe


def session_lock(bv: Any) -> threading.Lock:
    """One lock per analysis session so that operations on a file do not overlap."""
    session = _session_id(bv) or id(bv)
    with _SESSION_LOCKS_GUARD:
        lock = _SESSION_LOCKS.get(session)
        if lock is None:
            lock = _SESSION_LOCKS[session] = threading.Lock()
        return lock


# ----------------------------------------------------------------------- state

_NUMBER_KEYS = ("base", "oep", "oep_rva")
_TEXT_KEYS = ("module_map", "overrides")
STATE_FORMAT = "pe-rebuilder-state"
MODULE_OVERRIDES_FORMAT = "pe-rebuilder-module-overrides"
METADATA_VERSION = 1
"""Version written into the per-view JSON documents.  Readers take the keys
they know whatever the version says; a document without one is version 0
(written by earlier versions)."""


def _parse_json(text: str) -> Any:
    """``json.loads(text)``, or None for damaged text (including nesting deep
    enough to exhaust the recursion limit, or memory)."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError, MemoryError):
        return None


def load_state(bv: Any) -> dict[str, Any]:
    """Per-view settings stored in the database: ``base`` (the module base),
    ``oep_rva`` (the remembered entry point, an RVA), ``oep`` (an entry point
    stored as an absolute address by earlier versions), ``module_map`` and
    ``overrides`` (the paths the files were loaded from).  Missing or damaged
    metadata yields ``{}``."""
    try:
        raw = bv.query_metadata(STATE_KEY)
    except Exception:
        return {}
    if not isinstance(raw, str):
        return {}
    value = _parse_json(raw)
    state: dict[str, Any] = {}
    if isinstance(value, dict):
        for key in _NUMBER_KEYS:
            item = value.get(key)
            if isinstance(item, str):
                try:
                    number = int(item, 16)
                except ValueError:
                    continue
                if 0 <= number < 1 << 64:
                    state[key] = number
        for key in _TEXT_KEYS:
            path = value.get(key)
            if isinstance(path, str) and path:
                state[key] = path
    return state


def save_state(bv: Any, **changes: Any) -> dict[str, Any]:
    """Update the stored state (``None`` removes a key) and return it.  The
    stored document is versioned JSON (``format`` and ``version`` keys);
    damaged state is replaced."""
    state = load_state(bv)
    for key, value in changes.items():
        if value is None:
            state.pop(key, None)
        else:
            state[key] = value
    encoded = {key: (f"{value:#x}" if key in _NUMBER_KEYS else value) for key, value in state.items()}
    encoded.update(format=STATE_FORMAT, version=METADATA_VERSION)
    bv.store_metadata(STATE_KEY, json.dumps(encoded, sort_keys=True))
    return state


def store_text(bv: Any, key: str, text: Optional[str]) -> None:
    """Store (or, with None, remove) a document in the database."""
    if text is None:
        try:
            bv.remove_metadata(key)
        except Exception:
            pass
        return
    bv.store_metadata(key, text)


def load_text(bv: Any, key: str) -> Optional[str]:
    try:
        value = bv.query_metadata(key)
    except Exception:
        return None
    return value if isinstance(value, str) and value else None


def stored_oep(bv: Any, source: ImageSource, size: int) -> tuple[Optional[int], str]:
    """The remembered entry point as an RVA, and a note when one was stored but
    cannot be used."""
    state = load_state(bv)
    if "oep_rva" in state:
        rva = state["oep_rva"]
        if 0 <= rva < size:
            return rva, ""
        return None, f"the remembered entry point RVA {rva:#x} is outside the {size:#x}-byte image and was ignored"
    if "oep" in state:  # earlier versions stored an absolute address
        address = state["oep"]
        for base in (source.annotation_base, source.read_address, source.load_base):
            rva = address - base
            if 0 <= rva < size:
                return rva, ""
        return None, (
            f"the remembered entry point {address:#x} (an address from an earlier session) is outside the module "
            "image and was ignored; pick it again with Rebuild PE with Entry Point Here"
        )
    return None, ""


# ---------------------------------------------------------------------- memory


def _safe_read(view: Any, address: int, size: int) -> bytes:
    if size <= 0 or address < 0 or address + size > 1 << 64:
        return b""
    try:
        data = view.read(address, size)
    except Exception:
        return b""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return b""
    return bytes(data[:size])


def read_memory(
    view: Any,
    address: int,
    size: int,
    *,
    is_cancelled: Optional[CancelCallback] = None,
) -> tuple[bytes, int]:
    """``size`` bytes from ``address``; unreadable pages read as zeros.

    Returns the bytes and the number of bytes that could not be read.
    """
    if not isinstance(size, int) or not 0 <= size <= MAX_IMAGE_SIZE:
        raise AdapterError(f"cannot read {size!r} bytes; the limit is {MAX_IMAGE_SIZE:#x}")
    out = bytearray(size)
    missing = 0
    offset = 0
    while offset < size:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("reading memory was cancelled")
        chunk = min(READ_CHUNK, size - offset)
        data = _safe_read(view, address + offset, chunk)
        out[offset : offset + len(data)] = data
        position = offset + len(data)
        end = offset + chunk
        while position < end:  # a short read: go on page by page
            page_end = min(end, ((address + position) // PAGE_SIZE + 1) * PAGE_SIZE - address)
            piece = _safe_read(view, address + position, page_end - position)
            out[position : position + len(piece)] = piece
            missing += page_end - position - len(piece)
            position = page_end
        offset = end
    return bytes(out), missing


# -------------------------------------------------------------------- debugger


def debugger_controller(bv: Any) -> Any:
    """The connected ``DebuggerController`` of ``bv``, or None."""
    try:
        from binaryninja.debugger import DebuggerController
    except Exception:
        return None
    try:
        controller = DebuggerController(bv)
        if not controller.connected:
            return None
    except Exception:
        return None
    return controller


def debugger_modules(controller: Any) -> list[LoadedModule]:
    """Modules of the debugged process, sorted by base address."""
    modules = []
    try:
        items = list(controller.modules)
    except Exception:
        return []
    for item in items:
        try:
            path = str(getattr(item, "name", "") or "")
            short = str(getattr(item, "short_name", "") or "") or os.path.basename(path.replace("\\", "/"))
            base = int(item.address)
            size = int(getattr(item, "size", 0) or 0)
        except Exception:
            continue
        if short and 0 < base < 1 << 64:
            modules.append(LoadedModule(name=os.path.basename(short.replace("\\", "/")), base=base, size=size, path=path))
    modules.sort(key=lambda module: (module.base, module.name))
    return modules


def debugger_ip(bv: Any) -> Optional[int]:
    """The instruction pointer of the debugged thread, or None."""
    controller = debugger_controller(bv)
    if controller is None:
        return None
    try:
        value = int(controller.ip)
    except Exception:
        return None
    return value if 0 < value < 1 << 64 else None


def _controller_view(controller: Any, bv: Any) -> Any:
    try:
        return controller.data or bv
    except Exception:
        return bv


def _private_ranges(controller: Any, modules: Sequence[LoadedModule]) -> list[tuple[int, int]]:
    """Executable memory regions of the process that belong to no module (where
    packers put redirection stubs).  Empty when the debugger reports no map."""
    try:
        regions = list(controller.memory_map)
    except Exception:
        return []
    spans = [(module.base, module.base + module.size) for module in modules if module.size]
    result = []
    for region in regions:
        try:
            start, size = int(region.start), int(region.size)
            executable = bool(getattr(region, "execute", True))
        except Exception:
            continue
        end = start + size
        if size <= 0 or not executable or any(low < end and start < high for low, high in spans):
            continue
        result.append((start, end))
    return result


def _module_list(modules: Sequence[LoadedModule]) -> str:
    listed = ", ".join(f"{module.name} at {module.base:#x}" for module in modules[:MAX_LISTED_MODULES])
    if len(modules) > MAX_LISTED_MODULES:
        listed += f" and {len(modules) - MAX_LISTED_MODULES} more"
    return listed or "none"


# ------------------------------------------------------------------ the image


def _file_names(bv: Any) -> list[str]:
    names = []
    for attribute in ("original_filename", "filename"):
        try:
            value = getattr(bv.file, attribute)
        except Exception:
            continue
        if isinstance(value, str) and value:
            name = os.path.basename(value.replace("\\", "/"))
            if name.lower().endswith(".bndb"):
                name = name[:-5]
            names.append(name)
    return names


def _view_base(view: Any) -> int:
    for attribute in ("image_base", "start"):
        try:
            value = getattr(view, attribute)
        except Exception:
            continue
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return 0


def _is_raw(view: Any) -> bool:
    try:
        return str(view.view_type) == "Raw"
    except Exception:
        return False


def looks_like_pe(bv: Any) -> bool:
    """True for a PE view, or a Raw view (or its parent) that starts with "MZ"."""
    try:
        view_type = str(bv.view_type)
    except Exception:
        return False
    if view_type == "PE":
        return True
    if view_type != "Raw":
        return False
    return _safe_read(bv, _view_base(bv), 2) == b"MZ"


def _header_at(view: Any, address: int) -> Optional[PEHeader]:
    head, _ = read_memory(view, address, PAGE_SIZE)
    try:
        return parse_pe_header(head)
    except ParseError:
        return None


def _identity(header: PEHeader) -> tuple[int, int, int]:
    return header.machine, header.size_of_image, header.timestamp


def is_own_module(bv: Any, module: LoadedModule, view: Any = None) -> bool:
    """True when ``module`` of the debugged process is the module this view
    shows: it has the name of the view's file, it is loaded at the view's
    image base, or its headers in memory have the machine, SizeOfImage and
    TimeDateStamp of the view's headers (or of its file on disk).  ``view``
    is the view of the process memory (default: the debugger's)."""
    if module_key(module.name) in {module_key(name) for name in _file_names(bv)}:
        return True
    if module.base == _view_base(bv):
        return True
    if view is None:
        controller = debugger_controller(bv)
        view = _controller_view(controller, bv) if controller is not None else bv
    theirs = _header_at(view, module.base)
    if theirs is None:
        return False
    mine = [_header_at(bv, _view_base(bv))]
    try:
        mine.append(_disk_header(bv))
    except ParseError:
        pass
    return any(header is not None and _identity(header) == _identity(theirs) for header in mine)


def _inferred_base(
    view: Any, address: int, header: PEHeader, *, is_cancelled: Optional[CancelCallback] = None
) -> Optional[int]:
    """The load base the relocated pointers of the image at ``address`` point
    to (see :func:`.core.fixups.infer_load_base`)."""
    size = header.size_of_image
    if not 0 < size <= MAX_IMAGE_SIZE:
        return None
    image, _ = read_memory(view, address, size, is_cancelled=is_cancelled)
    return infer_load_base(image, header, preferred=header.image_base, is_cancelled=is_cancelled)


_NOT_A_PE_ORIGIN = "the address of the image (its headers are not a PE header)"
BASE_PENDING = "the ImageBase in its headers, unless its relocated pointers show another (checked when it runs)"
"""``base_origin`` of an :class:`ImageSource` whose load base still has to be
inferred from its relocated pointers (``image_source(..., infer_base=False)``):
:func:`rebuild_view` and :func:`scan_view` do it in the background on the image
they read anyway."""


def _base_from_pointers(header: PEHeader, inferred: Optional[int]) -> tuple[int, str, tuple[str, ...]]:
    """``(load base, where it came from, notes)`` for an image whose headers
    are ``header`` and whose relocated pointers point to ``inferred``."""
    if inferred is None or inferred == header.image_base:
        return header.image_base, "the ImageBase in its headers", ()
    return inferred, f"inferred from its relocated pointers (its headers say ImageBase {header.image_base:#x})", (
        f"the image seems to be loaded at {inferred:#x}: its relocated pointers point into an image at that address, "
        f"while its headers give ImageBase {header.image_base:#x} (a loader relocated it without updating the "
        f"headers); {inferred:#x} is used as the load base",
    )


def _offline_load_base(view: Any, address: int) -> tuple[int, str, tuple[str, ...]]:
    """``(load base, where it came from, notes)`` of a PE image at ``address``
    of a view that is not the debugged process: the ImageBase in its headers,
    unless its relocated pointers show it was relocated elsewhere (a manual
    mapper that did not update the headers)."""
    header = _header_at(view, address)
    if header is None:
        return address, _NOT_A_PE_ORIGIN, ()
    return _base_from_pointers(header, _inferred_base(view, address, header))


def _settle_into(
    notes: list[str], source: ImageSource, image: bytes, is_cancelled: Optional[CancelCallback]
) -> ImageSource:
    """:func:`_settle_load_base`, with the notes it adds inserted into
    ``notes`` where the source's own notes end (where they are when the base
    is inferred up front)."""
    settled = _settle_load_base(source, image, is_cancelled=is_cancelled)
    added = settled.notes[len(source.notes) :]
    if added:
        notes[len(source.notes) : len(source.notes)] = added
    return settled


def _settle_load_base(
    source: ImageSource, image: bytes, *, is_cancelled: Optional[CancelCallback] = None
) -> ImageSource:
    """``source`` with its load base inferred from the image's relocated
    pointers when it was left pending (:data:`BASE_PENDING`); ``image`` is the
    memory image already read from ``source``.  The result is the one
    :func:`_offline_load_base` gives."""
    if source.base_origin != BASE_PENDING:
        return source
    try:
        header = parse_pe_header(image[:PAGE_SIZE])
    except ParseError:
        return replace(source, load_base=source.read_address, base_origin=_NOT_A_PE_ORIGIN)
    size = header.size_of_image
    inferred = None
    if 0 < size <= MAX_IMAGE_SIZE:
        blob = image[:size] + bytes(max(0, size - len(image)))
        inferred = infer_load_base(blob, header, preferred=header.image_base, is_cancelled=is_cancelled)
    load, origin, notes = _base_from_pointers(header, inferred)
    return replace(source, load_base=load, base_origin=origin, notes=source.notes + notes)


def load_base_choices(
    bv: Any, address: int, *, is_cancelled: Optional[CancelCallback] = None
) -> list[tuple[int, str]]:
    """``(base, description)`` candidates for the load base of the PE image at
    ``address`` of this view: where its relocated pointers point (first, when
    that differs) and the ImageBase in its headers."""
    header = _header_at(bv, address)
    if header is None:
        return []
    choices = []
    inferred = _inferred_base(bv, address, header, is_cancelled=is_cancelled)
    if inferred is not None and inferred != header.image_base:
        choices.append((inferred, "where its relocated pointers point"))
    choices.append((header.image_base, "the ImageBase in its headers"))
    return choices


def image_source(bv: Any, *, base: Optional[int] = None, infer_base: bool = True) -> ImageSource:
    """Find the memory image of the view's module.

    With a connected debugger the image is read from the debugged process: the
    module loaded at ``base`` (default: the base stored with Set Module Base),
    else the module named like the view's file, else the module loaded at the
    view's image base.  A stored base that no module has is taken as the
    address of a PE image in process memory when an MZ header is there;
    otherwise (a base stored in an earlier session, before ASLR moved the
    module) the module is detected again and a note says so.  A base that
    selects a module other than the view's own (see :func:`is_own_module`)
    yields a ``"module"`` source: that module is not shown by this view, so
    nothing of the view (its file on disk, overlay, overrides, remembered
    entry point, addresses) applies to it.

    Otherwise the view itself is the image: a Raw view of a dump starts at the
    image's first byte and its load address is ``base``, the stored base, or
    the ImageBase in its headers (unless its relocated pointers show that it
    was loaded elsewhere); any other view is read at its image base.

    Inferring the load base from the relocated pointers reads the whole image.
    With ``infer_base=False`` (for command callbacks, which must return
    quickly) that is left to :func:`rebuild_view` and :func:`scan_view`, which
    read the image in the background anyway: the source then carries the
    ImageBase in its headers and ``base_origin`` :data:`BASE_PENDING`.
    """
    state = load_state(bv)
    explicit = base is not None
    by_hand = not explicit and "base" in state
    if base is None:
        base = state.get("base")
    controller = debugger_controller(bv)
    if controller is not None:
        view = _controller_view(controller, bv)
        modules = tuple(debugger_modules(controller))
        start = _view_base(bv)
        notes: tuple[str, ...] = ()
        main = None
        if base is not None:
            main = next((module for module in modules if module.base == base), None)
            if main is None:
                if explicit or _safe_read(view, base, 2) == b"MZ":
                    return ImageSource(
                        view, base, base, 0, True, modules, None, f"image_{base:x}", "address", (), by_hand
                    )
                notes = (
                    f"the module base {base:#x} set with Set Module Base matches no module or PE image of this "
                    "process (it may come from an earlier session); the module was detected again - Clear Module "
                    "Base forgets it",
                )
                by_hand = False
            elif not is_own_module(bv, main, view):
                origin = "set with Set Module Base" if by_hand else "given"
                return ImageSource(
                    view, main.base, main.base, main.size, True, modules, None, main.name, "module",
                    (
                        f"the module base {base:#x} {origin} is where {main.name} is loaded, which is not this "
                        "view's module (its name and headers differ); it was rebuilt as another module of the "
                        "process, without this view's file on disk, overlay, import overrides and remembered entry "
                        "point - Clear Module Base goes back to this view's module",
                    ),
                    by_hand,
                )
        if main is None:
            wanted = {module_key(name) for name in _file_names(bv)}
            main = next((module for module in modules if module_key(module.name) in wanted), None)
            if main is None:
                main = next((module for module in modules if module.base == start), None)
        if main is None:
            names = ", ".join(_file_names(bv)[:1]) or "this view's file"
            raise AdapterError(
                f"The debugged process has no module matching this view ({names}, or a module loaded at "
                f"{start:#x}). Loaded modules: {_module_list(modules)}. Use PE Rebuilder > Rebuild Module... to "
                "pick one, or Set Module Base... to the address this view's module was loaded at."
            )
        view_base = None if _is_raw(bv) else start
        return ImageSource(
            view, main.base, main.base, main.size, True, modules, view_base, main.name, "view", notes, by_hand
        )
    if _is_raw(bv):
        start = _view_base(bv)
        if base is not None:
            return ImageSource(bv, start, base, view_base=start, base_set_by_hand=by_hand)
        if not infer_base:
            header = _header_at(bv, start)
            if header is None:
                return ImageSource(bv, start, start, view_base=start, base_origin=_NOT_A_PE_ORIGIN)
            return ImageSource(bv, start, header.image_base, view_base=start, base_origin=BASE_PENDING)
        load, origin, notes = _offline_load_base(bv, start)
        return ImageSource(bv, start, load, view_base=start, notes=notes, base_origin=origin)
    start = _view_base(bv)
    return ImageSource(
        bv, start, start if base is None else base, view_base=start, base_set_by_hand=by_hand,
        notes=_dump_opened_as_pe(bv),
    )


def _dump_opened_as_pe(bv: Any) -> tuple[str, ...]:
    """A note when the file behind a (non-Raw) PE view looks like a memory dump:
    exactly SizeOfImage bytes long while its sections' file data ends elsewhere.
    Binary Ninja maps such a file by its raw offsets, which is wrong for a
    memory layout."""
    view = _disk_view(bv)
    if view is None:
        return ()
    length = 0
    for attribute in ("length", "end"):
        value = getattr(view, attribute, 0)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            length = value
            break
    head, _ = read_memory(view, 0, 0x10000)
    header = parse_pe_header(head)
    raw_end = max(
        [header.size_of_headers]
        + [effective_raw_offset(section, header.file_alignment) + section.raw_size for section in header.sections if section.raw_size]
    )
    if length != header.size_of_image or raw_end == length:
        return ()
    return (
        f"the file is exactly SizeOfImage ({length:#x}) bytes long but its sections' file data ends at {raw_end:#x}: "
        "it looks like a memory dump opened as a PE file, which Binary Ninja maps by file offsets; reopen it as a "
        "Raw view (File > Open with Options...)",
    )


def module_source(bv: Any, module: LoadedModule) -> ImageSource:
    """Another module of the debugged process."""
    controller = debugger_controller(bv)
    if controller is None:
        raise AdapterError("the debugger is not connected")
    modules = tuple(debugger_modules(controller))
    return ImageSource(
        _controller_view(controller, bv), module.base, module.base, module.size, True, modules, None, module.name, "module"
    )


def address_source(
    bv: Any, address: int, *, load_base: Optional[int] = None, infer_base: bool = True
) -> ImageSource:
    """A PE image at ``address``: in the debugged process when the debugger is
    connected (for example one a loader mapped by hand; it was loaded at
    ``address``), else in the view.  In a view the load base is ``load_base``
    when given, else the ImageBase in its headers - or, when its relocated
    pointers show that it was relocated elsewhere without updating them, the
    address they point to (with a note).  With ``infer_base=False`` (for
    command callbacks) that check is left to :func:`rebuild_view` and
    :func:`scan_view` (``base_origin`` :data:`BASE_PENDING`)."""
    if not isinstance(address, int) or not 0 <= address < 1 << 64:
        raise AdapterError(f"{address!r} is not an address")
    if load_base is not None and (not isinstance(load_base, int) or not 0 <= load_base < 1 << 64):
        raise AdapterError(f"{load_base!r} is not an address")
    controller = debugger_controller(bv)
    if controller is not None:
        modules = tuple(debugger_modules(controller))
        view = _controller_view(controller, bv)
        source = ImageSource(view, address, address, 0, True, modules, None, f"image_{address:x}", "address")
    elif load_base is not None:
        source = ImageSource(
            bv, address, load_base, view_base=address, name=f"image_{address:x}", kind="address",
            base_origin="given when the command was run",
        )
    elif not infer_base:
        header = _header_at(bv, address)
        load, origin = (address, _NOT_A_PE_ORIGIN) if header is None else (header.image_base, BASE_PENDING)
        source = ImageSource(
            bv, address, load, view_base=address, name=f"image_{address:x}", kind="address", base_origin=origin
        )
    else:
        load, origin, notes = _offline_load_base(bv, address)
        source = ImageSource(
            bv, address, load, view_base=address, name=f"image_{address:x}", kind="address", notes=notes,
            base_origin=origin,
        )
    head, _ = read_memory(source.view, address, PAGE_SIZE)
    if head[:2] != b"MZ":
        raise AdapterError(f"there is no PE image (MZ header) at {address:#x}")
    return source


MAX_IMAGE_SEARCH = 0x2000000
"""How far below an address :func:`source_containing` looks for the MZ header
of a PE image that contains it."""


def _image_size(bv: Any, source: ImageSource) -> int:
    try:
        header, _ = read_header(bv, source)
    except PERebuilderError:
        return source.size_hint
    return max(header.size_of_image, source.size_hint)


def _region_starts(controller: Any, address: int) -> list[int]:
    """Starts of the debugger's memory regions at or below ``address`` (at most
    :data:`MAX_IMAGE_SEARCH` below it, page-aligned), highest first; empty when
    there is no debugger or it reports no map."""
    if controller is None:
        return []
    low = max(0, address - MAX_IMAGE_SEARCH)
    try:
        regions = list(controller.memory_map)
    except Exception:
        regions = []
    starts = []
    for region in regions:
        try:
            start = int(region.start)
        except Exception:
            continue
        if low <= start <= address and start % PAGE_SIZE == 0:
            starts.append(start)
    return sorted(set(starts), reverse=True)


def _header_candidates(controller: Any, address: int) -> list[int]:
    """Page addresses at or below ``address`` where the MZ header of an image
    that contains it may be: the starts of the debugger's memory regions when
    it reports a map, else every page down to :data:`MAX_IMAGE_SEARCH` below."""
    starts = _region_starts(controller, address)
    if starts:
        return starts
    low = max(0, address - MAX_IMAGE_SEARCH)
    top = address - address % PAGE_SIZE
    return list(range(top, low - 1, -PAGE_SIZE))


def _mz_candidates(
    controller: Any, view: Any, address: int, is_cancelled: Optional[CancelCallback] = None
) -> Iterator[int]:
    """The :func:`_header_candidates` of ``address`` that start with "MZ" in
    ``view``, highest first.  Without a memory map the pages are read in
    blocks of :data:`READ_CHUNK` bytes, not one read per page.
    ``is_cancelled()`` is polled before each read; a true result raises
    :class:`.core.errors.Cancelled`."""
    starts = _region_starts(controller, address)
    if starts:
        for start in starts:
            if is_cancelled is not None and is_cancelled():
                raise Cancelled("the search for the image was cancelled")
            if _safe_read(view, start, 2) == b"MZ":
                yield start
        return
    low = max(0, address - MAX_IMAGE_SEARCH)
    first = -(-low // PAGE_SIZE) * PAGE_SIZE  # the lowest candidate page
    block_end = address - address % PAGE_SIZE + PAGE_SIZE
    while block_end > first:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("the search for the image was cancelled")
        block_start = max(first, block_end - READ_CHUNK)
        data, _ = read_memory(view, block_start, block_end - block_start, is_cancelled=is_cancelled)
        for page in range(block_end - PAGE_SIZE, block_start - 1, -PAGE_SIZE):
            if data[page - block_start : page - block_start + 2] == b"MZ":
                yield page
        block_end = block_start


def source_containing(
    bv: Any, address: int, *, infer_base: bool = True, is_cancelled: Optional[CancelCallback] = None
) -> tuple[ImageSource, int]:
    """The image ``address`` of this view lies in, and the address's RVA in it:
    the view's module, else (with the debugger) the module of the process that
    contains it, else a PE image whose MZ header is at a page boundary below it
    and whose SizeOfImage covers it.  Outside the view's own module the
    addresses of the view are process addresses (with the debugger) or
    addresses of the view.  ``infer_base`` is passed to :func:`image_source`
    for the view's own module and to :func:`address_source` for an image
    found below the address.  ``is_cancelled()`` is polled while pages are
    searched for the MZ header; a true result raises
    :class:`.core.errors.Cancelled`."""
    if not isinstance(address, int) or not 0 <= address < 1 << 64:
        raise AdapterError(f"{address!r} is not an address")
    own: Optional[ImageSource] = None
    try:
        own = image_source(bv, infer_base=infer_base)
    except AdapterError:
        own = None
    own_size = _image_size(bv, own) if own is not None else 0
    if not own_size:
        own = None  # the view shows no PE image of its own
    if own is not None and own.annotation_base <= address < own.annotation_base + own_size:
        return own, address - own.annotation_base
    outside = (
        f"{address:#x} is outside the module image ({own.annotation_base:#x}-{own.annotation_base + own_size:#x})"
        if own is not None
        else f"{address:#x} is not inside this view's module"
    )
    controller = debugger_controller(bv)
    if controller is not None:
        for module in debugger_modules(controller):
            if module.base <= address < module.base + module.size:
                if own is not None and own.live and own.load_base == module.base:
                    # The process address of the view's module, in a view that shows it elsewhere.
                    raise AdapterError(f"{outside}; this view shows the module at {own.annotation_base:#x}")
                return module_source(bv, module), address - module.base
    view = _controller_view(controller, bv) if controller is not None else bv
    for start in _mz_candidates(controller, view, address, is_cancelled):
        header = _header_at(view, start)
        if header is None:
            continue
        if address < start + header.size_of_image and not (own is not None and own.read_address == start):
            return address_source(bv, start, infer_base=infer_base), address - start
        break
    where = "a module of the debugged process" if controller is not None else "a module"
    raise AdapterError(
        f"{outside}, and not inside {where} or a PE image whose headers are less than {MAX_IMAGE_SEARCH:#x} bytes "
        "below it"
    )


def _same_view(view: Any, bv: Any) -> bool:
    """True when ``view`` is ``bv``: Binary Ninja hands out a new wrapper of a
    view's handle (``file.raw``, ``parent_view``) unless the view is cached, and
    ``BinaryView.__eq__`` compares the handles."""
    if view is bv:
        return True
    try:
        return bool(view == bv)
    except Exception:
        return False


def _disk_view(bv: Any) -> Optional[Any]:
    """The Raw view of the file the view was opened from, when it is a PE file."""
    candidates = []
    try:
        candidates.append(bv.parent_view)
    except Exception:
        pass
    try:
        candidates.append(bv.file.raw)
    except Exception:
        pass
    for view in candidates:
        if view is None or _same_view(view, bv):
            continue
        head, _ = read_memory(view, 0, 0x10000)
        try:
            parse_pe_header(head)
        except ParseError:
            continue
        return view
    return None


def _disk_header(bv: Any) -> Optional[PEHeader]:
    view = _disk_view(bv)
    if view is None:
        return None
    head, _ = read_memory(view, 0, 0x10000)
    return parse_pe_header(head)


def read_header(bv: Any, source: ImageSource, *, header_source: str = HEADER_AUTO) -> tuple[PEHeader, list[str]]:
    """Headers of the memory image.

    ``header_source`` is ``"auto"`` (the in-memory headers, or the headers of
    the file on disk when those are damaged - an anti-dump trick), ``"memory"``
    or ``"disk"``.  The file on disk is only used for the view's own module."""
    notes: list[str] = []
    disk_allowed = source.kind == "view"
    if header_source == HEADER_DISK:
        disk = _disk_header(bv) if disk_allowed else None
        if disk is None:
            raise AdapterError("Header Source is set to disk, but no PE file on disk is available for this module")
        notes.append("the headers of the file on disk were used (Header Source: disk)")
        return disk, notes
    head, _ = read_memory(source.view, source.read_address, 0x10000)
    try:
        return parse_pe_header(head), notes
    except ParseError as exc:
        error = exc
    fallback = _disk_header(bv) if disk_allowed and header_source == HEADER_AUTO else None
    if fallback is None:
        hint = " (set Header Source to auto or disk to use the file on disk)" if header_source == HEADER_MEMORY else ""
        raise AdapterError(f"the headers at {source.read_address:#x} are not a PE header: {error}{hint}")
    notes.append(f"the in-memory headers are damaged ({error}); the headers of the file on disk were used")
    return fallback, notes


def dump_image(
    source: ImageSource,
    header: PEHeader,
    *,
    is_cancelled: Optional[CancelCallback] = None,
) -> tuple[bytes, list[str]]:
    """Read the whole memory image (SizeOfImage bytes, or the size the debugger
    reports when that is larger)."""
    notes = []
    size = max(header.size_of_image, source.size_hint)
    for section in header.sections:
        size = max(size, section.vaddr + section.virtual_extent)
    if size <= 0:
        raise AdapterError("the image size is 0")
    if size > MAX_IMAGE_SIZE:
        raise AdapterError(f"the image is {size:#x} bytes; the limit is {MAX_IMAGE_SIZE:#x}")
    data, missing = read_memory(source.view, source.read_address, size, is_cancelled=is_cancelled)
    if missing:
        notes.append(f"{missing:#x} bytes of the image could not be read and were replaced by zeros")
    return data, notes


def _overlay_from_file(path: str, header: Optional[PEHeader]) -> tuple[Optional[bytes], str]:
    """The overlay of the PE file at ``path`` (None and a reason when it cannot
    be used: unreadable, too large, not a PE file, or not the file of the
    module whose in-memory headers are ``header``)."""
    try:
        data = _read_file(path, MAX_IMAGE_SIZE)
    except AdapterError:
        return None, f"{path} is larger than {MAX_IMAGE_SIZE:#x} bytes"
    except OSError as exc:
        return None, f"{path} cannot be read ({exc.strerror or exc})"
    try:
        file_header = parse_pe_header(data[:0x10000])
        overlay = find_overlay(data, file_header)
    except ParseError as exc:
        return None, f"{path} is not a PE file ({exc})"
    if header is not None and (file_header.machine, file_header.size_of_image) != (header.machine, header.size_of_image):
        return None, (
            f"{path} is not the file of this module (its machine or SizeOfImage {file_header.size_of_image:#x} differs "
            f"from the image's {header.size_of_image:#x})"
        )
    return overlay.data, ""


def _overlay_paths(bv: Any, source: ImageSource) -> list[str]:
    """Files on disk the module may have been loaded from, best first."""
    paths = []
    module = next((module for module in source.modules if module.base == source.load_base), None)
    if module is not None and module.path and os.path.isabs(module.path):
        paths.append(module.path)
    if source.kind == "view" and not _is_raw(bv):
        try:
            original = bv.file.original_filename
        except Exception:
            original = None
        if isinstance(original, str) and original and not original.lower().endswith(".bndb"):
            paths.append(original)
    return list(dict.fromkeys(paths))


def _original_overlay(bv: Any, source: ImageSource, header: Optional[PEHeader] = None) -> tuple[bytes, list[str]]:
    """The overlay of the module's file on disk, and notes when none could be
    appended or it came from a file the debugger or the view names.

    The file is the Raw view the view was opened from; else the path the
    debugger reports for the module, or the file the view was opened from.  A
    PE image found at an address has no file; a dump opened as a Raw view is
    not the original file."""
    if source.kind == "address":
        return b"", [f"no overlay was appended: {source.name} is a PE image found in memory, which has no file on disk"]
    if source.kind == "view":
        view = _disk_view(bv)
        if view is not None:
            return _overlay_of_view(view)
    reasons = []
    for path in _overlay_paths(bv, source):
        data, reason = _overlay_from_file(path, header)
        if data is None:
            reasons.append(reason)
            continue
        return data, ([f"the overlay was taken from {path}"] if data else [])
    if reasons:
        return b"", [f"no overlay was appended: {'; '.join(reasons)}"]
    if source.kind == "view" and _is_raw(bv):
        why = "this view is a memory dump opened as a Raw view, and the module's original file is not known"
    else:
        why = f"no file on disk is known for {source.name or 'the module'}"
    return b"", [f"no overlay was appended: {why}"]


def _overlay_of_view(view: Any) -> tuple[bytes, list[str]]:
    """The overlay of the PE file shown by the Raw view ``view``."""
    length = 0
    for attribute in ("length", "end"):
        try:
            value = getattr(view, attribute)
        except Exception:
            continue
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            length = value
            break
    if not 0 < length <= MAX_IMAGE_SIZE:
        return b"", ([f"the file on disk is larger than {MAX_IMAGE_SIZE:#x} bytes; its overlay was not appended"] if length else [])
    data, _ = read_memory(view, 0, length)
    try:
        overlay = find_overlay(data)
    except ParseError:
        return b"", []
    return overlay.data, []


# --------------------------------------------------------------------- exports


def exports_from_process(
    view: Any,
    modules: Sequence[LoadedModule],
    *,
    exclude_base: Optional[int] = None,
    is_cancelled: Optional[CancelCallback] = None,
    progress: Optional[ProgressCallback] = None,
) -> tuple[list[ModuleExports], list[str]]:
    """Exports of every module, read from the process memory behind ``view``.
    ``progress`` (optional) is called with ``reading exports k/N: <module>``
    before each module is read."""
    results, notes = [], []

    def reader(address: int, size: int) -> bytes:
        return _safe_read(view, address, size)

    total = len(modules)
    for number, module in enumerate(modules, 1):
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("reading exports was cancelled")
        if exclude_base is not None and module.base == exclude_base:
            continue
        if progress is not None:
            progress(f"reading exports {number}/{total}: {module.name}")
        limit = module.size if 0 < module.size <= MAX_IMAGE_SIZE else MAX_IMAGE_SIZE
        try:
            exported = parse_exports_from_memory(reader, module.base, module_name=module.name, size_limit=limit)
        except ParseError as exc:
            notes.append(f"the exports of {module.name} could not be read: {exc}")
            continue
        if module.size and not exported.size:
            exported = replace(exported, size=module.size)
        results.append(exported)
    return results, notes


def _read_file(path: str, limit: int) -> bytes:
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise AdapterError(f"{path} is larger than {limit} bytes")
    return data


_WINDOWS_ABSOLUTE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]{2})")
"""A Windows drive or UNC path, absolute on every host (``os.path.isabs`` only
knows them on Windows)."""


def _spec_path(spec: ModuleSpec, base_dir: str) -> str:
    assert spec.path is not None
    if os.path.isabs(spec.path) or _WINDOWS_ABSOLUTE.match(spec.path):
        return spec.path
    return os.path.join(base_dir, spec.path)


def _dll_file_problem(file_path: str) -> str:
    """Why the DLL file a module map names cannot be read ("" when it can): it
    must be a regular file (not a directory, FIFO or device, which could block
    or never end) of at most :data:`MAX_DLL_FILE_SIZE` bytes."""
    try:
        info = os.stat(file_path)
    except OSError as exc:
        return str(exc.strerror or exc)
    if not stat.S_ISREG(info.st_mode):
        return "it is not a regular file"
    if info.st_size > MAX_DLL_FILE_SIZE:
        return f"it is larger than {MAX_DLL_FILE_SIZE} bytes"
    return ""


def exports_from_module_map_text(
    text: str, base_dir: str, *, is_cancelled: Optional[CancelCallback] = None
) -> tuple[list[ModuleExports], list[str]]:
    """Exports of the modules of a module map; relative DLL paths are relative
    to ``base_dir``.  ``is_cancelled()`` is polled before each module; a true
    result raises :class:`.core.errors.Cancelled`."""
    specs = parse_module_map(text)
    results, notes = [], []
    for spec in specs:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("reading exports was cancelled")
        if spec.exports is not None:
            # Every name and ordinal of every address, so that forwarders of
            # other modules and import directories that use an alias or an
            # ordinal still resolve; direct exports win over forwarded ones.
            symbols: dict[str, int] = {}
            for table in (spec.exports, spec.forwarded or {}):
                for address in sorted(table):
                    for label in spec.names(address):
                        symbols.setdefault(label, address)
            results.append(
                ModuleExports(
                    name=spec.name,
                    base=spec.base,
                    exports=dict(spec.exports),
                    symbols=symbols,
                    size=spec.size,
                    hints=dict(spec.hints or {}),
                    resolved=dict(spec.forwarded or {}),
                )
            )
            continue
        file_path = _spec_path(spec, base_dir)
        problem = _dll_file_problem(file_path)
        if problem:
            notes.append(f"the exports of {spec.name} could not be read from {file_path}: {problem}")
            continue
        try:
            data = _read_file(file_path, MAX_DLL_FILE_SIZE)
            exported = parse_exports(data, base=spec.base, module_name=spec.name)
            results.append(replace(exported, size=spec.size or exported.size))
        except (OSError, PERebuilderError) as exc:
            notes.append(f"the exports of {spec.name} could not be read from {file_path}: {exc}")
    return results, notes


def exports_from_module_map(
    path: str, *, is_cancelled: Optional[CancelCallback] = None
) -> tuple[list[ModuleExports], list[str]]:
    """Exports of the modules listed in the module map at ``path``."""
    try:
        data = _read_file(path, MAX_MODULE_MAP_SIZE)
    except OSError as exc:
        raise AdapterError(f"the module map {path} cannot be read: {exc}") from exc
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ParseError(f"the module map is not UTF-8: {exc.reason}") from None
    return exports_from_module_map_text(text, os.path.dirname(os.path.abspath(path)), is_cancelled=is_cancelled)


_LOCAL_LONG_PATH = re.compile(r"^[\\/]{2}[?.][\\/][A-Za-z]:(?:[\\/]|$)")


def _network_path(path: str) -> bool:
    """A UNC or device path (two leading slashes or backslashes), whose check
    can block. A long-form local path such as ``\\\\?\\C:\\...`` is not one."""
    if len(path) < 2 or path[0] not in "\\/" or path[1] not in "\\/":
        return False
    return _LOCAL_LONG_PATH.match(path) is None


def module_map_report(
    text: str,
    path: str,
    *,
    is_cancelled: Optional[CancelCallback] = None,
    unchecked: Optional[list[str]] = None,
) -> tuple[int, list[str], list[str]]:
    """``(module count, missing DLL files, problems)`` of a module map: DLL
    paths that do not exist and modules whose address ranges overlap. Network
    and device paths are not checked, as that can block for a long time; they
    are appended to ``unchecked`` when it is given."""
    specs = parse_module_map(text)
    base_dir = os.path.dirname(os.path.abspath(path))
    missing = []
    for spec in specs:
        if is_cancelled is not None and is_cancelled():
            raise Cancelled("checking the module map was cancelled")
        if spec.exports is not None:
            continue
        file_path = _spec_path(spec, base_dir)
        if _network_path(file_path):
            if unchecked is not None:
                unchecked.append(file_path)
        elif not os.path.isfile(file_path):
            missing.append(file_path)
    problems = []
    sized = sorted((spec.base, spec.base + spec.size, spec.name) for spec in specs if spec.size)
    for (start, end, name), (other_start, _other_end, other) in zip(sized, sized[1:]):
        if other_start < end:
            problems.append(f"{name} ({start:#x}-{end:#x}) overlaps {other} at {other_start:#x}")
    return len(specs), missing, problems


def module_map_from_debugger(
    bv: Any,
    *,
    embed_exports: bool = True,
    resolve_forwarders: bool = True,
    is_cancelled: Optional[CancelCallback] = None,
    notes: Optional[list[str]] = None,
) -> str:
    """A module map (JSON) of the debugged process's modules.

    With ``embed_exports`` (the default) every module's exports are read from
    the process memory, forwarders resolved, and stored in the map, so it
    describes exactly this process even when DLL files on disk change or a
    module has no file; paths are kept for reference and sizes recorded.
    Without it only names, bases and paths are written."""
    controller = debugger_controller(bv)
    if controller is None:
        raise AdapterError("the debugger is not connected")
    modules = debugger_modules(controller)
    sink = notes if notes is not None else []
    specs = []
    if embed_exports:
        view = _controller_view(controller, bv)
        exported, read_notes = exports_from_process(view, modules, is_cancelled=is_cancelled)
        sink.extend(read_notes)
        index = build_export_index(exported, resolve_forwarders=resolve_forwarders)
        by_base = {module.base: module for module in exported}
        for module in modules:
            found = by_base.get(module.base)
            if found is None:
                if module.path:
                    specs.append(ModuleSpec(name=module.name, base=module.base, path=module.path, size=module.size))
                continue
            mapping = index.exports.get(found.name, {})
            forwarded = index.forwarded.get(found.name, frozenset())
            aliases: dict[int, tuple[str, ...]] = {}
            truncated = 0
            for address, names in index.aliases.get(found.name, {}).items():
                if address in mapping and len(names) > 1:
                    if len(names) > MAX_ALIASES:
                        truncated += 1
                    aliases[address] = tuple(names[1:MAX_ALIASES])
            if truncated:
                sink.append(
                    f"{found.name}: {truncated} address(es) have more than {MAX_ALIASES} export names; only the first "
                    f"{MAX_ALIASES} were saved"
                )
            specs.append(
                ModuleSpec(
                    name=module.name,
                    base=module.base,
                    path=module.path or None,
                    exports={address: name for address, name in mapping.items() if address not in forwarded},
                    size=module.size or found.size,
                    forwarded={address: mapping[address] for address in sorted(forwarded) if address in mapping},
                    hints=dict(found.hints) or None,
                    aliases=aliases or None,
                )
            )
    else:
        specs = [
            ModuleSpec(name=module.name, base=module.base, path=module.path, size=module.size)
            for module in modules
            if module.path
        ]
    kept = []
    for spec in specs:
        problem = module_spec_problem(spec)
        if problem is None:
            kept.append(spec)
        else:
            sink.append(f"{spec.name[:80]!r} was left out of the module map: {problem}")
    specs = kept
    if not specs:
        raise AdapterError("the debugger reports no modules with a path or readable exports")
    try:
        return dump_module_map(specs)
    except ParseError as exc:
        if embed_exports and "larger than" in str(exc):
            raise ParseError(f"{exc}; turn off the setting Embed Exports in Module Maps to save paths only") from None
        raise


def _local_api_sets() -> Optional[dict[str, str]]:
    root = os.environ.get("SystemRoot") or os.environ.get("windir")
    if not root:
        return None
    path = os.path.join(root, "System32", "apisetschema.dll")
    try:
        return parse_api_set_section(_read_file(path, 16 * 1024 * 1024))
    except (OSError, PERebuilderError):
        return None


_PEB_COMMANDS = ("? @$peb", "r $peb")
"""DbgEng commands that print the address of the PEB (the ``$peb`` pseudo-register)."""
_HEX_AFTER_EQUALS = re.compile(r"=\s*(?:0x)?([0-9a-fA-F][0-9a-fA-F`]*)")
_PEB_LAYOUTS = ((8, 0x60, 0x68), (4, 0x30, 0x38))
"""(pointer size, offset of the PEB in the TEB, offset of ApiSetMap in the PEB)."""
MAX_SCANNED_REGIONS = 0x10000
MAX_SCHEMA_CANDIDATES = 8
"""Most memory regions with an API set schema header that are parsed."""


def _layouts(pointer_size: int) -> list[tuple[int, int, int]]:
    """PEB layouts to try, the module's pointer size first (a WOW64 process
    also has a native 64-bit PEB)."""
    return sorted(_PEB_LAYOUTS, key=lambda layout: layout[0] != pointer_size)


def _pointer(view: Any, address: int, size: int) -> int:
    raw = _safe_read(view, address, size)
    return int.from_bytes(raw, "little") if len(raw) == size else 0


def _schema_size(view: Any, address: int, limit: int = MAX_API_SET_SIZE) -> int:
    """The size an API set schema header (version 6) at ``address`` of the
    process gives, or 0 when there is none of a plausible size."""
    if not address:
        return 0
    head = _safe_read(view, address, 8)
    if len(head) < 8:
        return 0
    version, size = struct.unpack_from("<II", head)
    if version != 6 or not 28 <= size <= min(limit, MAX_API_SET_SIZE):
        return 0
    return size


def _schema_at(view: Any, address: int, limit: int = MAX_API_SET_SIZE) -> Optional[dict[str, str]]:
    """The API set schema at ``address`` of the process, or None."""
    return _schema_of_size(view, address, _schema_size(view, address, limit))


def _schema_of_size(view: Any, address: int, size: int) -> Optional[dict[str, str]]:
    """The ``size``-byte API set schema at ``address`` (0: none), or None."""
    if not size:
        return None
    data, missing = read_memory(view, address, size)
    if missing:
        return None
    try:
        schema = parse_api_set_schema(data)
    except ParseError:
        return None
    return schema if any(key.startswith(API_SET_PREFIXES) for key in schema) else None


def _teb_from_registers(controller: Any, pointer_size: int) -> list[int]:
    """TEB addresses from the segment base registers the adapter exposes."""
    names = ("gsbase", "gs_base") if pointer_size == 8 else ("fsbase", "fs_base")
    names += ("fsbase", "fs_base") if pointer_size == 8 else ("gsbase", "gs_base")  # WOW64 / the other layout
    found = []
    for name in names:
        try:
            value = int(controller.get_reg_value(name))
        except Exception:
            continue
        if 0 < value < 1 << 64 and value not in found:
            found.append(value)
    return found


def _peb_from_backend(controller: Any) -> list[int]:
    """PEB addresses printed by the debugger backend for ``$peb`` (DbgEng)."""
    command = getattr(controller, "execute_backend_command", None)
    if not callable(command):
        return []
    found = []
    for text in _PEB_COMMANDS:
        try:
            output = command(text)
        except Exception:
            continue
        if not isinstance(output, str):
            continue
        for token in _HEX_AFTER_EQUALS.findall(output):
            try:
                value = int(token.replace("`", ""), 16)
            except ValueError:
                continue
            if 0 < value < 1 << 64 and value not in found:
                found.append(value)
        if found:
            break
    return found


def _schema_from_memory_map(controller: Any, view: Any, modules: Sequence[LoadedModule]) -> Optional[dict[str, str]]:
    """The API set schema found at the start of a read-only memory region of
    the process that belongs to no module (where the system maps it).  At most
    :data:`MAX_SCHEMA_CANDIDATES` regions that start with a schema header are
    read and parsed: a process could map many crafted copies."""
    try:
        regions = list(controller.memory_map)
    except Exception:
        return None
    spans = [(module.base, module.base + module.size) for module in modules if module.size]
    candidates = 0
    for region in regions[:MAX_SCANNED_REGIONS]:
        try:
            start, size = int(region.start), int(region.size)
            executable = bool(getattr(region, "execute", False))
        except Exception:
            continue
        if size < 28 or executable or any(low < start + size and start < high for low, high in spans):
            continue
        claimed = _schema_size(view, start, size)
        if not claimed:
            continue
        candidates += 1
        if candidates > MAX_SCHEMA_CANDIDATES:
            break
        schema = _schema_of_size(view, start, claimed)
        if schema:
            return schema
    return None


def _process_api_sets(
    controller: Any, view: Any, pointer_size: int, modules: Sequence[LoadedModule] = ()
) -> Optional[tuple[dict[str, str], str]]:
    """The API set schema of the debugged process and how it was found.

    ``PEB->ApiSetMap`` is reached through the TEB in the gsbase/fsbase
    register when the adapter exposes it, else through the PEB address the
    backend prints for ``$peb`` (DbgEng); else the schema is looked for at the
    start of the process's memory regions."""
    for teb in _teb_from_registers(controller, pointer_size):
        for size, peb_offset, map_offset in _layouts(pointer_size):
            peb = _pointer(view, teb + peb_offset, size)
            schema = _schema_at(view, _pointer(view, peb + map_offset, size)) if peb else None
            if schema:
                return schema, "PEB ApiSetMap"
    for peb in _peb_from_backend(controller):
        for size, _peb_offset, map_offset in _layouts(pointer_size):
            schema = _schema_at(view, _pointer(view, peb + map_offset, size))
            if schema:
                return schema, "PEB ApiSetMap, the PEB found with the debugger's $peb"
    schema = _schema_from_memory_map(controller, view, modules)
    if schema:
        return schema, "found in its memory map"
    return None


SUPPORTED_API_SET_VERSION = 6
_OLDER_API_SET_VERSIONS = (2, 4)
"""Schema versions of Windows 7 (2) and Windows 8 and 8.1 (4) that are
recognised but not read."""


MAX_OLDER_API_SET_CONTRACTS = 4096
"""Most contracts an older (version 2 or 4) schema header may claim."""
MAX_OLDER_API_SET_NAME = 0x200
"""Longest contract name, in bytes, of an older schema."""
_OLDER_API_SET_LAYOUTS = {2: (8, 12, 0), 4: (16, 24, 4)}
"""Header size, entry size and offset of the (NameOffset, NameLength) pair in
an entry, per older schema version."""


def _older_schema_version(view: Any, address: int) -> int:
    """The version (2 or 4) of the older API set schema at ``address`` of the
    process, or 0 when the bytes there are not one.  The header is checked
    before a version is named: the contract count, the entry array (readable,
    and inside the schema's Size for version 4) and every entry's name (inside
    the schema, after the entry array, of an even, bounded length); the first
    name must read as printable UTF-16 text."""
    head = _safe_read(view, address, 16)
    if len(head) < 8:
        return 0
    version = int.from_bytes(head[:4], "little")
    if version not in _OLDER_API_SET_VERSIONS:
        return 0
    header, entry_size, name_field = _OLDER_API_SET_LAYOUTS[version]
    if version == 2:
        count, limit = int.from_bytes(head[4:8], "little"), MAX_API_SET_SIZE
    else:
        if len(head) < 16:
            return 0
        limit, _flags, count = struct.unpack_from("<III", head, 4)
        if not header <= limit <= MAX_API_SET_SIZE:
            return 0
    table_end = header + count * entry_size
    if not 0 < count <= MAX_OLDER_API_SET_CONTRACTS or table_end > limit:
        return 0
    table = _safe_read(view, address + header, count * entry_size)
    if len(table) != count * entry_size:
        return 0
    names = [struct.unpack_from("<II", table, index * entry_size + name_field) for index in range(count)]
    for offset, length in names:
        if not 0 < length <= MAX_OLDER_API_SET_NAME or length % 2 or offset < table_end or offset + length > limit:
            return 0
    offset, length = names[0]
    first = _safe_read(view, address + offset, length)
    if len(first) != length:
        return 0
    if any(not 0x20 <= unit <= 0x7E for (unit,) in struct.iter_unpack("<H", first)):
        return 0
    return version


def _api_set_map_addresses(controller: Any, view: Any, pointer_size: int) -> Iterator[int]:
    """``PEB->ApiSetMap`` of each PEB found, in the order the PEBs are tried.
    For a TEB, the other pointer size's layout is tried only when the
    module's own layout gives no PEB; for a PEB the backend prints, only when
    the module's own layout gives no ApiSetMap."""
    for teb in _teb_from_registers(controller, pointer_size):
        for size, peb_offset, map_offset in _layouts(pointer_size):
            peb = _pointer(view, teb + peb_offset, size)
            if peb:
                yield _pointer(view, peb + map_offset, size)
                break
    for peb in _peb_from_backend(controller):
        for size, _peb_offset, map_offset in _layouts(pointer_size):
            address = _pointer(view, peb + map_offset, size)
            if address:
                yield address
                break


def _unsupported_schema_version(controller: Any, view: Any, pointer_size: int) -> int:
    """The version of an older API set schema that ``PEB->ApiSetMap`` of the
    debugged process points to (0 when none is found).  Only version 6
    (Windows 10 and later) is read; this names the version in the report when
    the process's schema is an older one.  The first PEB with a non-zero
    ApiSetMap decides: a version is named only when a valid older schema
    header is there (:func:`_older_schema_version`)."""
    for address in _api_set_map_addresses(controller, view, pointer_size):
        if address:
            return _older_schema_version(view, address)
    return 0


def _api_sets(bv: Any, source: ImageSource, pointer_size: int) -> tuple[Optional[dict[str, str]], str]:
    rejected = ""
    if source.live:
        controller = debugger_controller(bv)
        if controller is not None:
            found = _process_api_sets(controller, source.view, pointer_size, source.modules)
            if found:
                schema, how = found
                return schema, f"the debugged process ({how}, {len(schema)} contracts)"
            version = _unsupported_schema_version(controller, source.view, pointer_size)
            if version:
                rejected = (
                    f"the debugged process's schema is version {version}, which is not read: only version "
                    f"{SUPPORTED_API_SET_VERSION} (Windows 10 and later) is supported"
                )
    schema = _local_api_sets()
    if schema:
        if rejected:
            where = f"{rejected}; "
        else:
            where = "the debugged process's schema was not found; " if source.live else ""
        return schema, f"apisetschema.dll of this computer ({where}{len(schema)} contracts)"
    if rejected:
        return None, f"not available ({rejected}); API set forwarders are resolved by function name"
    return None, "not available; API set forwarders are resolved by function name"


def collect_exports(
    bv: Any,
    source: ImageSource,
    *,
    resolve_forwarders: bool = True,
    use_api_sets: bool = False,
    pointer_size: int = 8,
    is_cancelled: Optional[CancelCallback] = None,
    progress: Optional[ProgressCallback] = None,
) -> ExportCollection:
    """Exports of the other modules of the process: from the debugger when it is
    connected, else from the module map stored for the view.  ``progress``
    (optional) reports each module read from the process."""
    collection = ExportCollection()
    if source.live:
        exclude = source.load_base if source.kind != "address" else None
        if progress is None:
            modules, notes = exports_from_process(
                source.view, source.modules, exclude_base=exclude, is_cancelled=is_cancelled
            )
        else:
            modules, notes = exports_from_process(
                source.view, source.modules, exclude_base=exclude, is_cancelled=is_cancelled, progress=progress
            )
        collection.source = f"the debugger ({len(modules)} modules read from process memory)"
    else:
        state = load_state(bv)
        path = state.get("module_map")
        text = load_text(bv, MODULE_MAP_KEY)
        if text is not None:
            base_dir = os.path.dirname(os.path.abspath(path)) if path else os.getcwd()
            modules, notes = exports_from_module_map_text(text, base_dir, is_cancelled=is_cancelled)
        elif path:
            modules, notes = exports_from_module_map(path, is_cancelled=is_cancelled)
        else:
            collection.warnings.append(NO_EXPORTS_MESSAGE.replace("No export", "no export").rstrip("."))
            return collection
        collection.source = f"the module map {path or '(stored in the database)'} ({len(modules)} modules)"
    api_sets = None
    if use_api_sets and resolve_forwarders:
        api_sets, collection.api_sets = _api_sets(bv, source, pointer_size)
    collection.warnings.extend(notes)
    collection.warnings.extend(export_problems(modules))
    collection.modules = [module.name for module in modules]
    collection.index = build_export_index(modules, resolve_forwarders=resolve_forwarders, api_sets=api_sets)
    collection.exports = collection.index.exports
    return collection


def export_source_available(bv: Any, source: ImageSource) -> bool:
    """True when exports can be collected (debugger, or a module map)."""
    if source.live:
        return True
    state = load_state(bv)
    return bool(state.get("module_map")) or load_text(bv, MODULE_MAP_KEY) is not None


def import_directory_usable(bv: Any, source: ImageSource, header: PEHeader) -> bool:
    """True when the memory image has an import directory with usable lookup tables."""
    try:
        image, _ = dump_image(source, header)
    except AdapterError:
        return False
    return bool(read_import_directory(image, header).descriptors)


def stored_overrides(bv: Any) -> Optional[ImportOverrides]:
    """The import overrides stored for the view's own module."""
    text = load_text(bv, OVERRIDES_KEY)
    if text is None:
        return None
    return parse_import_overrides(text)


def _module_overrides(bv: Any) -> dict[str, dict[str, str]]:
    """Override files stored for other modules: ``{module key: {"name",
    "path", "text"}}``.  Damaged metadata yields ``{}``."""
    text = load_text(bv, MODULE_OVERRIDES_KEY)
    if text is None:
        return {}
    value = _parse_json(text)
    table = value.get("modules") if isinstance(value, dict) else None
    if not isinstance(table, dict):
        return {}
    result = {}
    for key, entry in table.items():
        if isinstance(key, str) and isinstance(entry, dict) and isinstance(entry.get("text"), str):
            result[key] = {
                "name": str(entry.get("name") or key),
                "path": str(entry.get("path") or ""),
                "text": entry["text"],
            }
    return result


def _own_names(bv: Any) -> set[str]:
    return {module_key(name) for name in _file_names(bv)}


def overrides_for(bv: Any, source: ImageSource) -> tuple[Optional[ImportOverrides], str]:
    """The import overrides that apply to ``source`` and where they came from.

    The view's own module uses the overrides loaded without a ``module`` (or
    with the name of the view's file); any other module or PE image uses the
    ones loaded for its name (``image_<address>`` for an image at an
    address)."""
    if source.kind == "view":
        own = stored_overrides(bv)
        if own is not None:
            return own, load_state(bv).get("overrides") or "stored in the database"
    entry = _module_overrides(bv).get(module_key(source.name)) if source.name else None
    if entry is None:
        return None, ""
    return parse_import_overrides(entry["text"]), entry["path"] or "stored in the database"


def store_overrides(bv: Any, text: str, overrides: ImportOverrides, path: str) -> str:
    """Store an override file for the module it names (the view's own module
    when it names none) and return that module's description."""
    target = overrides.module
    if not target or module_key(target) in _own_names(bv):
        store_text(bv, OVERRIDES_KEY, text)
        save_state(bv, overrides=path)
        return "this view's module"
    table = _module_overrides(bv)
    table[module_key(target)] = {"name": target, "path": path, "text": text}
    document = {"format": MODULE_OVERRIDES_FORMAT, "version": METADATA_VERSION, "modules": table}
    store_text(bv, MODULE_OVERRIDES_KEY, json.dumps(document, sort_keys=True))
    return target


def clear_overrides(bv: Any) -> int:
    """Forget every stored override file; return how many there were."""
    count = (1 if load_text(bv, OVERRIDES_KEY) is not None else 0) + len(_module_overrides(bv))
    store_text(bv, OVERRIDES_KEY, None)
    store_text(bv, MODULE_OVERRIDES_KEY, None)
    save_state(bv, overrides=None)
    return count


def has_overrides(bv: Any) -> bool:
    """True when any override document is stored (a presence check: nothing is
    parsed, so it is cheap enough for a menu predicate and a damaged document
    can still be cleared)."""
    return (
        "overrides" in load_state(bv)
        or load_text(bv, OVERRIDES_KEY) is not None
        or load_text(bv, MODULE_OVERRIDES_KEY) is not None
    )


def overridden_modules(bv: Any) -> list[str]:
    """Names of the other modules that have stored override files."""
    return sorted(entry["name"] for entry in _module_overrides(bv).values())


# ------------------------------------------------------------------ operations


def _inputs(
    bv: Any,
    source: ImageSource,
    collection: Optional[ExportCollection],
    header_notes: Sequence[str],
    overrides: Optional[ImportOverrides],
    extra: Sequence[tuple[str, str]],
    overrides_path: str = "",
) -> tuple[tuple[str, str], ...]:
    where = "the debugged process" if source.live else f"this view at {source.read_address:#x}"
    lines = [
        ("Module", f"{source.name or 'the module of this view'}, loaded at {source.load_base:#x}"),
        ("Image read from", where),
    ]
    if source.base_set_by_hand:
        lines.append(("Module base", "set with Set Module Base... (Clear Module Base detects it again)"))
    if source.base_origin:
        lines.append(("Load base", source.base_origin))
    if collection is not None:
        lines.append(("Export source", collection.source))
        if collection.api_sets:
            lines.append(("API set schema", collection.api_sets))
    if any("file on disk" in note for note in header_notes):
        lines.append(("Headers", "from the file on disk"))
    if overrides is not None:
        path = overrides_path or load_state(bv).get("overrides") or "stored in the database"
        lines.append(
            ("Import overrides", f"{path} ({len(overrides.slots)} slot(s), {overrides.mode} mode; Clear Import "
             "Overrides stops applying them)")
        )
    return tuple(lines) + tuple(extra)


def _analysis_context(bv: Any, source: ImageSource) -> tuple[Optional[Callable[[int, int], bytes]], list[tuple[int, int]]]:
    if not source.live:
        return None, []
    controller = debugger_controller(bv)
    private = _private_ranges(controller, source.modules) if controller is not None else []

    def reader(address: int, size: int) -> bytes:
        return _safe_read(source.view, address, size)

    return reader, private


def scan_view(
    bv: Any,
    source: ImageSource,
    *,
    options: RebuildOptions,
    resolve_forwarders: bool = True,
    use_api_sets: bool = False,
    header_source: str = HEADER_AUTO,
    progress: Optional[ProgressCallback] = None,
    is_cancelled: Optional[CancelCallback] = None,
    inputs: Sequence[tuple[str, str]] = (),
    export_progress: Optional[ProgressCallback] = None,
) -> tuple[IATAnalysis, list[str]]:
    """Analyse the module's IAT the way a rebuild would (without writing).
    ``export_progress`` (optional) reports each module whose exports are read
    from the process."""
    notes: list[str] = list(source.notes)
    header, header_notes = read_header(bv, source, header_source=header_source)
    notes += header_notes
    if progress:
        progress("reading the image")
    image, dump_notes = dump_image(source, header, is_cancelled=is_cancelled)
    notes += dump_notes
    source = _settle_into(notes, source, image, is_cancelled)
    if source.kind == "view" and options.fill_directories_from_disk:
        disk = _disk_header(bv)
        if disk is not None:
            header, fill_notes, _ = fill_empty_directories(header, disk, image)
            notes += fill_notes
    if options.repair_header:
        header, fixes = repair_header(header, len(image))
        notes += fixes
    if progress:
        progress("reading exports")
    collection = collect_exports(
        bv,
        source,
        resolve_forwarders=resolve_forwarders,
        use_api_sets=use_api_sets,
        pointer_size=header.pointer_size,
        is_cancelled=is_cancelled,
        progress=export_progress,
    )
    notes += collection.warnings
    if progress:
        progress("scanning for IAT slots")
    reader, private = _analysis_context(bv, source)
    overrides, overrides_path = overrides_for(bv, source)
    analysis = analyze_iat(
        image,
        header,
        collection.index if collection.exports else None,
        source.load_base,
        options=options.analysis_options(),
        memory_reader=reader,
        private_ranges=private,
        overrides=overrides,
        is_cancelled=is_cancelled,
    )
    if not collection.exports and not analysis.entries:
        raise AdapterError(NO_EXPORTS_MESSAGE)
    analysis = replace(
        analysis, inputs=_inputs(bv, source, collection, header_notes, overrides, inputs, overrides_path)
    )
    return analysis, notes


def rebuild_view(
    bv: Any,
    source: ImageSource,
    *,
    options: RebuildOptions,
    oep: Optional[int] = None,
    oep_source: str = "",
    resolve_forwarders: bool = True,
    use_api_sets: bool = False,
    header_source: str = HEADER_AUTO,
    append_overlay: bool = False,
    progress: Optional[ProgressCallback] = None,
    is_cancelled: Optional[CancelCallback] = None,
    inputs: Sequence[tuple[str, str]] = (),
    export_progress: Optional[ProgressCallback] = None,
    require_import_directory: bool = False,
) -> RebuildResult:
    """Dump the module, collect exports and rebuild a PE file.  ``oep`` is an RVA.

    With ``require_import_directory`` (no export information is available) the
    image must have an import directory with usable lookup tables, else
    :data:`NO_EXPORTS_MESSAGE` is raised.  ``export_progress`` (optional)
    reports each module whose exports are read from the process."""
    notes: list[str] = list(source.notes)
    header, header_notes = read_header(bv, source, header_source=header_source)
    notes += header_notes
    if progress:
        progress("reading the image")
    image, dump_notes = dump_image(source, header, is_cancelled=is_cancelled)
    notes += dump_notes
    if require_import_directory:
        if not read_import_directory(image, header).descriptors:
            raise AdapterError(NO_EXPORTS_MESSAGE)
        notes.append(
            "no export information is available (no debugger, no module map); only the import directory found "
            "in memory is used"
        )
    source = _settle_into(notes, source, image, is_cancelled)
    collection: Optional[ExportCollection] = None
    if options.rebuild_imports:
        if progress:
            progress("reading exports")
        collection = collect_exports(
            bv,
            source,
            resolve_forwarders=resolve_forwarders,
            use_api_sets=use_api_sets,
            pointer_size=header.pointer_size,
            is_cancelled=is_cancelled,
            progress=export_progress,
        )
        notes += collection.warnings
    overlay, overlay_notes = _original_overlay(bv, source, header) if append_overlay else (b"", [])
    notes += overlay_notes
    disk = _disk_header(bv) if source.kind == "view" and options.fill_directories_from_disk else None
    if progress:
        progress("rebuilding")
    reader, private = _analysis_context(bv, source)
    overrides, overrides_path = overrides_for(bv, source) if options.rebuild_imports else (None, "")
    result = rebuild_pe(
        image,
        collection.index if collection is not None and collection.exports else None,
        source.load_base,
        header=header,
        oep=oep,
        options=options,
        is_cancelled=is_cancelled,
        memory_reader=reader,
        private_ranges=private,
        overrides=overrides,
        overlay=overlay or None,
        disk_header=disk,
        oep_source=oep_source,
        inputs=_inputs(bv, source, collection, header_notes, overrides, inputs, overrides_path),
    )
    if notes:
        result = replace(result, warnings=tuple(notes) + result.warnings)
    return result


def remember_scan(bv: Any, analysis: IATAnalysis, mode: str, module: str = "") -> None:
    """Keep the last scan of the session for Save Last Scan as Import Overrides
    (for the most recent :data:`MAX_REMEMBERED_SCANS` sessions).  ``module``
    names the scanned module when it is not the view's own."""
    key = _session_id(bv) or id(bv)
    with _SESSION_LOCKS_GUARD:
        _LAST_SCANS.pop(key, None)
        _LAST_SCANS[key] = (analysis, 1 if mode == "replace" else 0, module)
        while len(_LAST_SCANS) > MAX_REMEMBERED_SCANS:
            _LAST_SCANS.pop(next(iter(_LAST_SCANS)))


def last_scan(bv: Any) -> Optional[tuple[IATAnalysis, str]]:
    found = _LAST_SCANS.get(_session_id(bv) or id(bv))
    if found is None:
        return None
    return found[0], "replace" if found[1] else "merge"


def last_scan_module(bv: Any) -> str:
    """The module the last scan was of, when it was not the view's own ("")."""
    found = _LAST_SCANS.get(_session_id(bv) or id(bv))
    return found[2] if found is not None else ""


def _symbol_name(entry: IATEntry) -> str:
    ordinal = parse_ordinal_name(entry.name)
    if ordinal is None:
        return entry.name
    return f"{module_key(entry.module)}_Ordinal_{ordinal}"


@contextlib.contextmanager
def _undo_step(bv: Any) -> Iterator[None]:
    """Group changes into one undo step when the view supports it."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    if not callable(begin):
        yield
        return
    state = begin()
    try:
        yield
    except BaseException:
        bv.revert_undo_actions(state)
        raise
    bv.commit_undo_actions(state)


def _get(bv: Any, method: str, address: int) -> Any:
    func = getattr(bv, method, None)
    if not callable(func):
        return None
    try:
        return func(address)
    except Exception:
        return None


ANNOTATION_PROGRESS_EVERY = 64
"""Slots named between two progress reports of :func:`annotate_slots`."""


def annotate_slots(
    bv: Any,
    source: ImageSource,
    entries: Sequence[IATEntry],
    *,
    progress: Optional[ProgressCallback] = None,
    is_cancelled: Optional[CancelCallback] = None,
) -> AnnotationResult:
    """Name each IAT slot after its import and add ``IAT: <module>!<function>``
    to its comment (a comment the user wrote is kept; the line is added to it).

    Slots get an ``ImportAddressSymbol`` named after the function (ordinals as
    ``<module>_Ordinal_<n>``).  The changes form one undo step.  Addresses are
    those of the view the command runs in (``source.view_base``) when it shows
    the module, else those of the process view.

    ``progress`` (optional) is called with ``naming IAT slots k/N`` every
    :data:`ANNOTATION_PROGRESS_EVERY` slots.  ``is_cancelled()`` (optional) is
    polled before each slot; when it returns true, naming stops, the slots
    named so far are kept as one undo step and the result has ``cancelled``
    set.  Cancelled before the first slot, no undo step is opened."""
    own_view = source.kind == "view" and (source.view_base is not None or not source.live)
    target = bv if own_view or source.view is None else source.view
    base = source.annotation_base
    symbol_type = binaryninja.SymbolType.ImportAddressSymbol
    named = replaced = kept = 0
    total = len(entries)
    if is_cancelled is not None and is_cancelled():
        return AnnotationResult(0, 0, 0, total=total, cancelled=True)  # no empty undo step
    cancelled = False
    with _undo_step(target):
        for number, entry in enumerate(entries):
            if number and is_cancelled is not None and is_cancelled():  # the first slot was polled above
                cancelled = True
                break
            if progress is not None and number % ANNOTATION_PROGRESS_EVERY == 0:
                progress(f"naming IAT slots {number + 1}/{total}")
            address = base + entry.rva
            name = bn_text(_symbol_name(entry))
            previous = _get(target, "get_symbol_at", address)
            if previous is not None and getattr(previous, "short_name", name) != name:
                replaced += 1
            target.define_user_symbol(
                binaryninja.Symbol(
                    symbol_type, address, name, full_name=bn_text(f"{entry.module}!{entry.name}"), raw_name=name
                )
            )
            line = bn_text(f"IAT: {entry.module}!{entry.name}")
            existing = _get(target, "get_comment_at", address)
            existing = existing if isinstance(existing, str) else ""
            if line not in existing.splitlines():
                if existing:
                    kept += 1
                    target.set_comment_at(address, f"{existing}\n{line}")
                else:
                    target.set_comment_at(address, line)
            named += 1
    return AnnotationResult(named, replaced, kept, total=total, cancelled=cancelled)


def annotate_iat(bv: Any, source: ImageSource, entries: Sequence[IATEntry]) -> int:
    """:func:`annotate_slots`, returning the number of slots annotated."""
    return annotate_slots(bv, source, entries).named


def default_output_name(bv: Any, header: Optional[PEHeader] = None, source: Optional[ImageSource] = None) -> str:
    if source is not None and source.kind != "view" and source.name:
        names = [source.name]
    else:
        names = _file_names(bv)
    stem = os.path.splitext(names[0])[0] if names else "module"
    extension = ".dll" if header is not None and header.is_dll else ".exe"
    return f"{stem or 'module'}_rebuilt{extension}"


def _discard_temporary(path: str) -> None:
    """Remove the unfinished temporary file that write_output itself created
    with ``tempfile.mkstemp`` in the same call (a missing file is ignored).

    This is the plugin's only file deletion, allowlisted by name in
    tests/test_structure.py.  It is called with nothing but that temporary
    path: never with the output path or any other file the user owns."""
    try:
        os.remove(path)
    except OSError:
        pass


def write_output(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` through a temporary file in the same directory,
    so a failure never leaves a truncated file behind."""
    if not isinstance(path, str) or not path:
        raise AdapterError("no output file was given")
    target = os.path.abspath(path)
    if os.path.isdir(target):
        raise AdapterError(f"{target} is a directory")
    directory = os.path.dirname(target)
    handle, temporary = tempfile.mkstemp(prefix=".pe_rebuilder_", dir=directory)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(temporary, target)
    except BaseException:
        _discard_temporary(temporary)
        raise
