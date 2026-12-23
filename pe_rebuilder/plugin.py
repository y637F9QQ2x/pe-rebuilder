"""Binary Ninja registration for PE Rebuilder: settings and plugin commands."""

from __future__ import annotations

import functools
import json
import os
import threading
import traceback
from dataclasses import replace
from typing import Any, Callable, Optional

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import Cancelled, PERebuilderError
from .core.iat_analysis import DELAY_IMPORT, DELAY_KEEP
from .core.module_map import MAX_MODULE_MAP_SIZE
from .core.overrides import MAX_OVERRIDES_SIZE, MODE_MERGE, MODE_REPLACE, dump_import_overrides, parse_import_overrides
from .core.rebuild import (
    RELOCATIONS_AUTO,
    RELOCATIONS_KEEP,
    RELOCATIONS_STRIP,
    TLS_CLEAR,
    TLS_CLEAR_OUTSIDE_ENTRY,
    TLS_KEEP,
    RebuildOptions,
    RebuildResult,
)
from .core.report import render_rebuild_markdown, render_rebuild_text, render_scan_markdown, render_scan_text
from .core.writer import DEFAULT_IMPORT_SECTION_NAME

__all__ = ["register"]

TITLE = "PE Rebuilder"
MENU = "PE Rebuilder\\"
SETTINGS_GROUP = "pe_rebuilder"
LINK_PREFIX = "binaryninja://?expr="
SETTING_TRIM = "pe_rebuilder.trimTrailingZeros"
SETTING_CLEAR_DYNAMIC_BASE = "pe_rebuilder.clearDynamicBase"
SETTING_REPAIR = "pe_rebuilder.repairHeaders"
SETTING_FORWARDERS = "pe_rebuilder.resolveForwarders"
SETTING_MAX_GAP = "pe_rebuilder.iatMaxGap"
SETTING_MIN_RUN = "pe_rebuilder.iatMinRun"
SETTING_SECTION_NAME = "pe_rebuilder.importSectionName"
SETTING_IMPORT_DIRECTORY = "pe_rebuilder.useImportDirectory"
SETTING_TRACE = "pe_rebuilder.traceStubs"
SETTING_CODE_REFS = "pe_rebuilder.requireCodeReferences"
SETTING_DELAY = "pe_rebuilder.delayImports"
SETTING_RELOCATIONS = "pe_rebuilder.relocations"
SETTING_TLS = "pe_rebuilder.tlsCallbacks"
SETTING_COOKIE = "pe_rebuilder.resetSecurityCookie"
SETTING_CFG = "pe_rebuilder.restoreCfgPointers"
SETTING_EXTEND = "pe_rebuilder.extendVirtualSize"
SETTING_OVERLAY = "pe_rebuilder.appendOverlay"
SETTING_HEADER_SOURCE = "pe_rebuilder.headerSource"
SETTING_FILL_DIRECTORIES = "pe_rebuilder.fillDirectoriesFromDisk"
SETTING_API_SETS = "pe_rebuilder.useApiSetSchema"
SETTING_EMBED_EXPORTS = "pe_rebuilder.embedModuleMapExports"

_UI_ONLY_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]


def _bool(title: str, default: bool, description: str) -> dict[str, Any]:
    return {"title": title, "type": "boolean", "default": default, "description": description, "ignore": _UI_ONLY_SCOPES}


def _choice(title: str, default: str, values: list[str], descriptions: list[str], description: str) -> dict[str, Any]:
    return {
        "title": title,
        "type": "string",
        "default": default,
        "enum": values,
        "enumDescriptions": descriptions,
        "description": description,
        "ignore": _UI_ONLY_SCOPES,
    }


SETTINGS: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        SETTING_TRIM,
        _bool(
            "Trim Trailing Zeros",
            False,
            "Drop the zero bytes at the end of each section's file data. The loader zero-fills sections, so the "
            "image in memory is the same; the file gets smaller.",
        ),
    ),
    (
        SETTING_CLEAR_DYNAMIC_BASE,
        _bool(
            "Clear DYNAMIC_BASE",
            False,
            "Clear IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE in the rebuilt file so that Windows loads it at the address "
            "it was dumped from instead of a random one.",
        ),
    ),
    (
        SETTING_REPAIR,
        _bool(
            "Repair Damaged Headers",
            True,
            "Replace invalid alignments, drop or merge broken section entries, sort the section table and fix "
            "section sizes that are 0 or overlap the next section before rebuilding.",
        ),
    ),
    (
        SETTING_FORWARDERS,
        _bool(
            "Resolve Forwarded Exports",
            True,
            "Follow forwarders such as KERNEL32.HeapAlloc -> NTDLL.RtlAllocateHeap so that IAT slots are attributed "
            "to the DLL the program imported from.",
        ),
    ),
    (
        SETTING_MAX_GAP,
        {
            "title": "IAT Maximum Gap",
            "type": "number",
            "default": 1,
            "minValue": 0,
            "maxValue": 64,
            "description": "Number of slots that may separate two IAT hits of the same run (1 allows the NULL slot "
            "between two DLLs).",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_MIN_RUN,
        {
            "title": "IAT Minimum Run Length",
            "type": "number",
            "default": 1,
            "minValue": 1,
            "maxValue": 1024,
            "description": "Runs with fewer resolved slots are ignored.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_SECTION_NAME,
        {
            "title": "Import Section Name",
            "type": "string",
            "default": DEFAULT_IMPORT_SECTION_NAME,
            "description": "Name of the section that holds the rebuilt import directory (1 to 8 Latin-1 characters).",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_IMPORT_DIRECTORY,
        _bool(
            "Use the Import Directory in Memory",
            True,
            "When the module's import directory survived in memory, its lookup tables name the function of every "
            "slot they describe (including hooked slots, ordinals and API set DLL names); they are used instead of "
            "guessing from the slot values.",
        ),
    ),
    (
        SETTING_TRACE,
        _bool(
            "Trace Redirection Stubs",
            True,
            "Resolve IAT slots that point to small jmp/push-ret/mov-jmp stubs (API redirection) by following the "
            "stubs to the export they lead to.",
        ),
    ),
    (
        SETTING_CODE_REFS,
        _bool(
            "Isolated Hits Need Code References",
            True,
            "Accept a lone IAT hit (a run of one slot outside the IAT directory) only when code reads it with call, "
            "jmp or mov; otherwise it is usually a global variable holding a function pointer.",
        ),
    ),
    (
        SETTING_DELAY,
        _choice(
            "Delay-Load Imports",
            DELAY_KEEP,
            [DELAY_KEEP, DELAY_IMPORT],
            [
                "Keep delay-loaded DLLs delay-loaded: reset bound slots to their delay-load thunks",
                "Import the functions of delay-loaded DLLs like normal imports",
            ],
            "How slots of the delay-load directory are handled. A DLL whose bound slots cannot be reset is imported "
            "normally.",
        ),
    ),
    (
        SETTING_RELOCATIONS,
        _choice(
            "Base Relocations",
            RELOCATIONS_AUTO,
            [RELOCATIONS_AUTO, RELOCATIONS_KEEP, RELOCATIONS_STRIP],
            [
                "Remove the relocations only when they would stop the file from loading or do not match the image",
                "Always keep the relocation directory as it is in memory",
                "Always remove the relocations (the file then only loads at its ImageBase)",
            ],
            "What to do with the base relocation directory, which is validated first. Removing it also sets "
            "RELOCS_STRIPPED and clears DYNAMIC_BASE.",
        ),
    ),
    (
        SETTING_TLS,
        _choice(
            "TLS Callbacks",
            TLS_KEEP,
            [TLS_KEEP, TLS_CLEAR_OUTSIDE_ENTRY, TLS_CLEAR],
            [
                "Keep every TLS callback (they are listed in the report)",
                "Remove the TLS callbacks that are not in the section of the entry point",
                "Remove all TLS callbacks",
            ],
            "TLS callbacks run before the entry point; in a packed program they often belong to the unpacking stub.",
        ),
    ),
    (
        SETTING_COOKIE,
        _bool(
            "Reset the Security Cookie",
            True,
            "Put the load config's /GS security cookie back to its default value, so that it is initialised again "
            "when the rebuilt file is loaded.",
        ),
    ),
    (
        SETTING_CFG,
        _bool(
            "Restore CFG Pointers",
            True,
            "Point Control Flow Guard check and dispatch pointers that hold run-time addresses of this process at "
            "equivalent ret / jmp rax stubs inside the image.",
        ),
    ),
    (
        SETTING_EXTEND,
        _bool(
            "Keep Data After VirtualSize",
            True,
            "When a section's last page holds non-zero bytes after its VirtualSize, extend the VirtualSize so they "
            "are kept.",
        ),
    ),
    (
        SETTING_OVERLAY,
        _bool(
            "Append Overlay",
            True,
            "Append the overlay of the file on disk (data after its last section, without a certificate) to the "
            "rebuilt file. Installers and self-extracting programs read it from their own file.",
        ),
    ),
    (
        SETTING_HEADER_SOURCE,
        _choice(
            "Header Source",
            adapter.HEADER_AUTO,
            [adapter.HEADER_AUTO, adapter.HEADER_MEMORY, adapter.HEADER_DISK],
            [
                "The headers in memory, or those of the file on disk when they are damaged",
                "Always the headers in memory",
                "Always the headers of the file on disk",
            ],
            "Which PE headers describe the image.",
        ),
    ),
    (
        SETTING_FILL_DIRECTORIES,
        _bool(
            "Fill Directories from Disk",
            True,
            "Fill data directories that are empty in the in-memory headers (Export, Resource, TLS, ...) from the "
            "headers of the file on disk when they point at data in the image.",
        ),
    ),
    (
        SETTING_API_SETS,
        _bool(
            "Use the API Set Schema",
            True,
            "Resolve forwarders to api-ms-*/ext-ms-* DLLs with the API set schema of the debugged process (or of "
            "this computer) instead of searching host DLLs by function name.",
        ),
    ),
    (
        SETTING_EMBED_EXPORTS,
        _bool(
            "Embed Exports in Module Maps",
            True,
            "Save Module Map from Debugger reads every module's exports from process memory and stores them in "
            "the map, so it stays exact when DLL files change; otherwise only paths are stored.",
        ),
    ),
)

_DEFAULTS = {key: properties["default"] for key, properties in SETTINGS}
_REGISTERED = False


class _Cancelled(Exception):
    """The user dismissed a prompt."""


class _Busy(Exception):
    """Another PE Rebuilder operation holds the session lock."""


# ------------------------------------------------------------------- helpers


def _ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def _message(bv: Any, title: str, text: str, *, error: bool = False) -> None:
    """Log ``text`` and, in the UI, also show it in a message box."""
    logger = adapter.get_logger(bv)
    text = adapter.bn_text(text)
    if error:
        logger.log_error(text)
    else:
        logger.log_info(text)
    if _ui_enabled():
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
        bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def _on_main_thread(func: Callable[[], None]) -> None:
    runner = getattr(bn, "execute_on_main_thread", None)
    if _ui_enabled() and callable(runner):
        runner(func)
    else:
        func()


def _with_progress(title: str, func: Callable[[Optional[Callable[[], bool]]], Any]) -> Any:
    """``func(is_cancelled)`` for work a command callback cannot avoid: in the
    user interface it runs in the background behind a cancellable progress
    dialog, so that the main thread stays responsive."""
    runner = getattr(bn, "run_progress_dialog", None)
    if not _ui_enabled() or not callable(runner):
        return func(None)
    results: list[Any] = []
    errors: list[BaseException] = []

    def task(progress: Callable[[int, int], bool]) -> None:
        try:
            results.append(func(lambda: not progress(0, 0)))
        except BaseException as exc:  # re-raised on the calling thread
            errors.append(exc)

    finished = runner(title, True, task)
    if errors:
        if isinstance(errors[0], Cancelled):
            raise _Cancelled()
        raise errors[0]
    if not finished or not results:
        raise _Cancelled()
    return results[0]


def _confirm(title: str, text: str) -> bool:
    """Ask a Yes/No question on the main thread and wait; False without a UI."""
    if not _ui_enabled():
        return False
    answers: list[Any] = []

    def ask() -> None:
        answers.append(
            bn.show_message_box(title, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.WarningIcon)
        )

    runner = getattr(bn, "execute_on_main_thread_and_wait", None)
    if callable(runner):
        runner(ask)
    else:
        ask()
    return bool(answers) and answers[0] == bn.MessageBoxButtonResult.YesButton


def _report(bv: Any, title: str, markdown: str, text: str) -> None:
    """Show a Markdown report tied to the view (so links navigate in it)."""
    if not _ui_enabled():
        adapter.get_logger(bv).log_info(text)
        return
    show = getattr(bv, "show_markdown_report", None)
    if callable(show):
        try:
            show(title, markdown, text)
            return
        except Exception:
            pass
    bn.show_markdown_report(title, markdown, text)


def _link(address: int) -> str:
    return f"{LINK_PREFIX}{address:#x}"


def _report_target(bv: Any, source: adapter.ImageSource) -> tuple[Any, Optional[Callable[[int], str]], Optional[int]]:
    """``(view to show the report in, link function, view base)`` for a report
    about ``source``: the view the command ran in when it shows the module
    (both addresses when they differ from the process's), else the debugger's
    view of the process, whose addresses the report then uses."""
    view_base = source.view_base if source.view_base is not None and source.view_base != source.load_base else None
    if source.view_base is not None:
        return bv, _link, view_base
    if source.live and source.view is not None:
        return source.view, _link, None
    return bv, None, None


def _setting(kind: str, key: str, default: Any) -> Any:
    try:
        settings = bn.Settings()
        if kind == "bool":
            return bool(settings.get_bool(key))
        if kind == "int":
            return int(settings.get_integer(key))
        return str(settings.get_string(key))
    except Exception:
        return default


def _choice_setting(key: str, allowed: tuple[str, ...], problems: list[str]) -> str:
    default = _DEFAULTS[key]
    value = _setting("str", key, default).strip()
    if value not in allowed:
        problems.append(f"setting {key.split('.', 1)[1]} {value!r} is not one of {', '.join(allowed)}; using {default}")
        return default
    return value


def options_from_settings(*, rebuild_imports: bool = True, problems: Optional[list[str]] = None) -> RebuildOptions:
    """The current settings as :class:`RebuildOptions`.  Invalid values fall back
    to defaults, with a note in ``problems`` for each."""
    notes = problems if problems is not None else []
    max_gap = _setting("int", SETTING_MAX_GAP, 1)
    if not 0 <= max_gap <= 64:
        notes.append(f"setting iatMaxGap {max_gap} is outside 0-64; using 1")
        max_gap = 1
    min_run = _setting("int", SETTING_MIN_RUN, 1)
    if not 1 <= min_run <= 1024:
        notes.append(f"setting iatMinRun {min_run} is outside 1-1024; using 1")
        min_run = 1
    name = _setting("str", SETTING_SECTION_NAME, DEFAULT_IMPORT_SECTION_NAME).strip()
    try:
        valid_name = 0 < len(name.encode("latin-1")) <= 8
    except UnicodeEncodeError:
        valid_name = False
    if not valid_name:
        notes.append(
            f"setting importSectionName {name!r} is not 1 to 8 Latin-1 characters; using {DEFAULT_IMPORT_SECTION_NAME}"
        )
        name = DEFAULT_IMPORT_SECTION_NAME
    return RebuildOptions(
        rebuild_imports=rebuild_imports,
        trim_trailing_zeros=_setting("bool", SETTING_TRIM, False),
        clear_dynamic_base=_setting("bool", SETTING_CLEAR_DYNAMIC_BASE, False),
        repair_header=_setting("bool", SETTING_REPAIR, True),
        import_section_name=name,
        max_gap=max_gap,
        min_run=min_run,
        use_import_directory=_setting("bool", SETTING_IMPORT_DIRECTORY, True),
        trace_stubs=_setting("bool", SETTING_TRACE, True),
        require_code_refs=_setting("bool", SETTING_CODE_REFS, True),
        delay_imports=_choice_setting(SETTING_DELAY, (DELAY_KEEP, DELAY_IMPORT), notes),
        relocations=_choice_setting(SETTING_RELOCATIONS, (RELOCATIONS_AUTO, RELOCATIONS_KEEP, RELOCATIONS_STRIP), notes),
        tls_callbacks=_choice_setting(SETTING_TLS, (TLS_KEEP, TLS_CLEAR_OUTSIDE_ENTRY, TLS_CLEAR), notes),
        reset_security_cookie=_setting("bool", SETTING_COOKIE, True),
        restore_cfg_pointers=_setting("bool", SETTING_CFG, True),
        extend_virtual_size=_setting("bool", SETTING_EXTEND, True),
        fill_directories_from_disk=_setting("bool", SETTING_FILL_DIRECTORIES, True),
    )


def _header_source(problems: list[str]) -> str:
    return _choice_setting(SETTING_HEADER_SOURCE, (adapter.HEADER_AUTO, adapter.HEADER_MEMORY, adapter.HEADER_DISK), problems)


def _changed_settings() -> tuple[tuple[str, str], ...]:
    """``("Settings", ...)`` listing the settings that differ from their defaults."""
    changed = []
    for key, properties in SETTINGS:
        default = properties["default"]
        kind = {"boolean": "bool", "number": "int"}.get(properties["type"], "str")
        value = _setting(kind, key, default)
        if value != default:
            shown = ("on" if value else "off") if kind == "bool" else value
            changed.append(f"{key.split('.', 1)[1]} = {shown}")
    return (("Settings", ", ".join(changed) if changed else "defaults"),)


def _as_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _ask_save(prompt: str, extension: str, default_name: str) -> str:
    path = _as_text(bn.get_save_filename_input(prompt, extension, default_name))
    if not path:
        raise _Cancelled()
    return path


def _ask_open(prompt: str, extension: str) -> str:
    path = _as_text(bn.get_open_filename_input(prompt, extension))
    if not path:
        raise _Cancelled()
    return path


def _read_document(path: str, limit: int) -> bytes:
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    return data


def _command(title: str) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Wrap a command: cancelled prompts are silent, errors are logged and shown."""

    def decorate(func: Callable[..., None]) -> Callable[..., None]:
        @functools.wraps(func)
        def wrapper(bv: Any, *args: Any) -> None:
            try:
                func(bv, *args)
            except _Cancelled:
                return
            except _Busy:
                _message(
                    bv,
                    title,
                    "Another PE Rebuilder operation is still running on this file. Try again when it has finished.",
                    error=True,
                )
            except (PERebuilderError, OSError) as exc:
                _message(bv, title, f"{title}: {exc}", error=True)
            except Exception as exc:
                adapter.get_logger(bv).log_error(f"{title} failed:\n{traceback.format_exc()}")
                _message(bv, title, f"{title} failed unexpectedly: {exc}", error=True)

        return wrapper

    return decorate


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    """is_valid callbacks must never raise."""

    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper


# ------------------------------------------------------------ background work


class _Task(bn.BackgroundTaskThread):
    """Runs ``work(task)`` in the background with progress, cancellation and the session lock."""

    def __init__(self, bv: Any, title: str, work: Callable[["_Task"], None], lock: threading.Lock) -> None:
        super().__init__(initial_progress_text=f"{TITLE}: {title}", can_cancel=True)
        self.bv = bv
        self.title = title
        self.work = work
        self.error: Optional[str] = None
        self._lock = lock
        self._released = False
        self._release_guard = threading.Lock()

    def release(self) -> None:
        with self._release_guard:
            if self._released:
                return
            self._released = True
        self._lock.release()

    def step(self, text: str) -> None:
        self.progress = f"{TITLE}: {text}"

    def is_cancelled(self) -> bool:
        try:
            return bool(self.cancelled)
        except Exception:
            return False

    def notify(self, text: str, *, error: bool = False) -> None:
        _on_main_thread(lambda: _message(self.bv, self.title, text, error=error))

    def run(self) -> None:
        try:
            self.work(self)
        except Cancelled:
            adapter.get_logger(self.bv).log_info(f"{self.title} was cancelled")
        except (PERebuilderError, OSError) as exc:
            self.error = str(exc)
            self.notify(f"{self.title}: {exc}", error=True)
        except Exception as exc:
            self.error = str(exc)
            adapter.get_logger(self.bv).log_error(f"{self.title} failed:\n{traceback.format_exc()}")
            self.notify(f"{self.title} failed unexpectedly: {exc}", error=True)
        finally:
            self.release()


def _start(bv: Any, title: str, work: Callable[[_Task], None]) -> None:
    lock = adapter.session_lock(bv)
    if not lock.acquire(blocking=False):
        raise _Busy()
    task: Optional[_Task] = None
    try:
        task = _Task(bv, title, work, lock)
        task.start()
    except BaseException:
        if task is None:
            lock.release()
        else:
            task.release()
        raise


# ------------------------------------------------------------------ rebuilds

_EP_REMEMBERED = "remembered from an earlier run (PE Rebuilder > Clear Remembered Entry Point forgets it)"
_EP_PICKED = "picked with Rebuild PE with Entry Point Here"
_EP_IP = "the debugger's current instruction pointer"


def _start_rebuild(
    bv: Any,
    title: str,
    source: adapter.ImageSource,
    *,
    oep: Optional[int],
    oep_source: str,
    rebuild_imports: bool,
    remember: Optional[int] = None,
) -> None:
    problems: list[str] = []
    options = options_from_settings(rebuild_imports=rebuild_imports, problems=problems)
    header_source = _header_source(problems)
    header, _ = adapter.read_header(bv, source, header_source=header_source)
    if oep is None and source.kind == "view":
        oep, note = adapter.stored_oep(bv, source, max(header.size_of_image, source.size_hint))
        if oep is not None:
            oep_source = _EP_REMEMBERED
        if note:
            problems.append(note)
    # Without export information only the import directory in memory can name
    # the imports; whether it can is checked in the background, on the image
    # the rebuild reads anyway.
    need_directory = rebuild_imports and not adapter.export_source_available(bv, source)
    path = _ask_save(
        "Save the rebuilt PE file as",
        "Executables (*.exe *.dll *.sys);;All Files (*)",
        adapter.default_output_name(bv, header, source),
    )
    forwarders = _setting("bool", SETTING_FORWARDERS, True)
    api_sets = _setting("bool", SETTING_API_SETS, True)
    overlay = _setting("bool", SETTING_OVERLAY, True)
    inputs = _changed_settings()

    def work(task: _Task) -> None:
        result = adapter.rebuild_view(
            bv,
            source,
            options=options,
            oep=oep,
            oep_source=oep_source,
            resolve_forwarders=forwarders,
            use_api_sets=api_sets,
            header_source=header_source,
            append_overlay=overlay,
            progress=task.step,
            is_cancelled=task.is_cancelled,
            inputs=inputs,
            require_import_directory=need_directory,
        )
        if problems:
            result = replace(result, warnings=tuple(problems) + result.warnings)
        if rebuild_imports and result.import_table is None:
            question = (
                f"Imports were not rebuilt: {result.import_problem}.\n\nWrite {os.path.basename(path)} anyway? It "
                "would keep the import directory found in memory, like Dump Image Without Rebuilding Imports."
            )
            if not _confirm(f"{TITLE}: {title}", question):
                adapter.get_logger(bv).log_warn(f"{title}: nothing was written ({result.import_problem})")
                markdown = render_rebuild_markdown(result, title=f"{TITLE}: {title} (not written)")
                text = render_rebuild_text(result, title=f"{TITLE}: {title} (not written)")
                _on_main_thread(lambda: _report(bv, f"{TITLE}: {title}", markdown, text))
                return
        adapter.write_output(path, result.data)
        if remember is not None and source.kind == "view":
            # Only now: a rebuild that failed, was cancelled or was not written remembers nothing.
            adapter.save_state(bv, oep_rva=remember, oep=None)
        # The load base the rebuild used (it is inferred in the background for a Raw dump).
        _finish_rebuild(bv, title, result, path, replace(source, load_base=result.image_base))

    _start(bv, title, work)


def _finish_rebuild(bv: Any, title: str, result: RebuildResult, path: str, source: adapter.ImageSource) -> None:
    imports = len(result.imports)
    summary = f"Wrote {os.path.basename(path)} ({len(result.data):#x} bytes"
    if result.import_table is not None:
        summary += f", {imports} imports)."
    elif result.rebuild_imports:
        summary += ", imports NOT rebuilt)."
    else:
        summary += ", imports unchanged)."
    summary += f" Entry point RVA {result.entry_point:#x}"
    summary += f" ({result.entry_point_source})." if result.entry_point_source else "."
    logger = adapter.get_logger(bv)
    logger.log_info(summary)
    for note in result.warnings:
        logger.log_warn(note)
    target, link, view_base = _report_target(bv, source)
    markdown = render_rebuild_markdown(
        result, title=f"{TITLE}: {title}", output_path=path, link=link, view_base=view_base
    )
    text = render_rebuild_text(result, title=f"{TITLE}: {title}", output_path=path, view_base=view_base)
    _on_main_thread(lambda: _report(target, f"{TITLE}: {title}", markdown, text))


@_command("Rebuild PE")
def rebuild_command(bv: Any) -> None:
    source = adapter.image_source(bv, infer_base=False)  # a Raw dump's base is inferred in the background
    _start_rebuild(bv, "Rebuild PE", source, oep=None, oep_source="", rebuild_imports=True)


_EP_HEADER = "the header's AddressOfEntryPoint"
_EP_CHOSEN = "an address given when the command was run"


def _title_for(source: adapter.ImageSource) -> str:
    return {"module": "Rebuild Module", "address": "Rebuild PE at Address"}.get(source.kind, "Rebuild PE")


@_command("Rebuild PE")
def rebuild_with_oep_here(bv: Any, address: int) -> None:
    """The selected address is the entry point of the image that contains it:
    the view's module, or (with the debugger) another module of the process or
    a PE image mapped by hand."""
    # The search for an image below the address can read many pages: not on the main thread.
    source, rva = _with_progress(
        f"{TITLE}: Rebuild PE",
        lambda cancelled: adapter.source_containing(bv, address, infer_base=False, is_cancelled=cancelled),
    )
    _start_rebuild(bv, _title_for(source), source, oep=rva, oep_source=_EP_PICKED, rebuild_imports=True, remember=rva)


@_command("Rebuild PE")
def rebuild_at_ip_command(bv: Any) -> None:
    ip = adapter.debugger_ip(bv)
    if ip is None:
        raise adapter.AdapterError("the debugger is not connected or reports no instruction pointer")
    source = adapter.image_source(bv)
    header, _ = adapter.read_header(bv, source, header_source=_header_source([]))
    size = max(header.size_of_image, source.size_hint)
    rva = ip - source.load_base
    if not 0 <= rva < size:
        mine = f"{source.name or 'the module'} ({source.load_base:#x}-{source.load_base + size:#x})"
        try:
            other, rva = adapter.source_containing(bv, ip)
        except adapter.AdapterError:
            raise adapter.AdapterError(
                f"the instruction pointer {ip:#x} is not inside {mine} or any other module or PE image of the process"
            ) from None
        question = (
            f"The instruction pointer {ip:#x} is not inside {mine} but inside {other.name} (RVA {rva:#x}).\n\n"
            f"Rebuild {other.name} with it as its entry point?"
        )
        if not _confirm(f"{TITLE}: Rebuild PE", question):
            if _ui_enabled():
                raise _Cancelled()
            raise adapter.AdapterError(
                f"the instruction pointer {ip:#x} is not inside {mine} but inside {other.name}; confirm rebuilding "
                f"{other.name} in the user interface"
            )
        source = other
    _start_rebuild(bv, _title_for(source), source, oep=rva, oep_source=_EP_IP, rebuild_imports=True, remember=rva)


def _ask_entry_point(bv: Any, source: adapter.ImageSource, title: str) -> tuple[Optional[int], str]:
    """Ask for the entry point of a module that is not the view's own: the
    header's, the debugger's instruction pointer (when it is inside the image)
    or an address.  Returns ``(rva or None, where it came from)``."""
    header, _ = adapter.read_header(bv, source, header_source=_header_source([]))
    size = max(header.size_of_image, source.size_hint)
    base = source.annotation_base
    choices: list[tuple[str, Optional[int], str]] = [
        (f"AddressOfEntryPoint in its headers (RVA {header.entry_point:#x})", None, ""),
    ]
    ip = adapter.debugger_ip(bv) if source.live else None
    if ip is not None and 0 <= ip - source.load_base < size:
        choices.append((f"The debugger's instruction pointer {ip:#x} (RVA {ip - source.load_base:#x})", ip - source.load_base, _EP_IP))
    choices.append(("Another address...", -1, _EP_CHOSEN))
    index = bn.get_choice_input(
        f"Entry point of the rebuilt {source.name} ({base:#x}-{base + size:#x})", f"{TITLE}: {title}",
        [label for label, _, _ in choices],
    )
    if index is None or not isinstance(index, int) or not 0 <= index < len(choices):
        raise _Cancelled()
    _, rva, origin = choices[index]
    if rva != -1:
        return rva, origin
    value = bn.get_address_input(
        f"Entry point of {source.name}: an address from {base:#x} to {base + size:#x}", f"{TITLE}: {title}"
    )
    if value is None:
        raise _Cancelled()
    if not isinstance(value, int) or not 0 <= value - base < size:
        raise adapter.AdapterError(f"{value!r} is outside {source.name} ({base:#x}-{base + size:#x})")
    return value - base, _EP_CHOSEN


def _module_labels(modules: list[adapter.LoadedModule]) -> list[str]:
    """Choice labels for ``modules``: Binary Ninja encodes choices as Latin-1,
    so other characters are shown escaped."""
    return [
        f"{module.name} at {module.base:#x}".encode("latin-1", "backslashreplace").decode("latin-1")
        for module in modules
    ]


def _module_or_own(bv: Any, module: adapter.LoadedModule) -> adapter.ImageSource:
    """The source of a module picked from the debugger's list: the view's own
    module (with its overrides, file and remembered entry point) when it is
    that one, else the module in the process."""
    own = None
    try:
        own = adapter.image_source(bv)
    except PERebuilderError:
        pass
    if own is not None and own.live and own.load_base == module.base:
        return own
    return adapter.module_source(bv, module)


@_command("Rebuild Module")
def rebuild_module_command(bv: Any) -> None:
    controller = adapter.debugger_controller(bv)
    if controller is None:
        raise adapter.AdapterError("the debugger is not connected")
    modules = adapter.debugger_modules(controller)
    if not modules:
        raise adapter.AdapterError("the debugger reports no modules")
    choices = _module_labels(modules)
    index = bn.get_choice_input("Module of the debugged process to rebuild", f"{TITLE}: Rebuild Module", choices)
    if index is None or not isinstance(index, int) or not 0 <= index < len(modules):
        raise _Cancelled()
    source = _module_or_own(bv, modules[index])
    oep, origin = _ask_entry_point(bv, source, "Rebuild Module")
    _start_rebuild(bv, "Rebuild Module", source, oep=oep, oep_source=origin, rebuild_imports=True)


def _address_target(bv: Any, title: str) -> adapter.ImageSource:
    """Ask for the address of a PE image (and, without the debugger, for the
    address it was loaded at) and return it as a source."""
    live = adapter.debugger_controller(bv) is not None
    where = "process memory" if live else "this view"
    value = bn.get_address_input(
        f"Address of a PE image in {where} (its MZ header), for example one a loader mapped by hand",
        f"{TITLE}: {title}",
    )
    if value is None:
        raise _Cancelled()
    if live:
        return adapter.address_source(bv, value)
    # Checks that there is an image; the base it gives is settled again in the background.
    detected = adapter.address_source(bv, value, infer_base=False)
    candidates = _with_progress(
        f"{TITLE}: {title}", lambda cancelled: adapter.load_base_choices(bv, value, is_cancelled=cancelled)
    )
    labels = [f"{base:#x} ({description})" for base, description in candidates] + ["Another address..."]
    index = bn.get_choice_input(
        f"Address the image at {value:#x} was loaded at in its process (its ImageBase in the rebuilt file, and "
        "the address exports are matched against)",
        f"{TITLE}: {title}",
        labels,
    )
    if index is None or not isinstance(index, int) or not 0 <= index < len(labels):
        raise _Cancelled()
    if index < len(candidates):
        base = candidates[index][0]
        # The first candidate is the base the pending source settles on.
        return detected if index == 0 else adapter.address_source(bv, value, load_base=base)
    base = bn.get_address_input(f"Load base of the image at {value:#x}", f"{TITLE}: {title}")
    if base is None:
        raise _Cancelled()
    return adapter.address_source(bv, value, load_base=base)


@_command("Rebuild PE at Address")
def rebuild_at_address_command(bv: Any) -> None:
    source = _address_target(bv, "Rebuild PE at Address")
    oep, origin = _ask_entry_point(bv, source, "Rebuild PE at Address")
    _start_rebuild(bv, "Rebuild PE at Address", source, oep=oep, oep_source=origin, rebuild_imports=True)


@_command("Dump Image")
def dump_command(bv: Any) -> None:
    source = adapter.image_source(bv, infer_base=False)
    _start_rebuild(bv, "Dump Image", source, oep=None, oep_source="", rebuild_imports=False)


# --------------------------------------------------------------------- scans


def _start_scan(
    bv: Any, title: str, selection: Optional[tuple[int, int]], source: Optional[adapter.ImageSource] = None
) -> None:
    if source is None:
        if selection is not None:
            start = selection[0]
            source = _with_progress(
                f"{TITLE}: {title}",
                lambda cancelled: adapter.source_containing(bv, start, infer_base=False, is_cancelled=cancelled),
            )[0]
        else:
            source = adapter.image_source(bv, infer_base=False)
    problems: list[str] = []
    options = options_from_settings(problems=problems)
    header_source = _header_source(problems)
    if selection is not None:
        start, length = selection
        base = source.annotation_base
        options = replace(options, scan_ranges=((start - base, start + length - base),))
    forwarders = _setting("bool", SETTING_FORWARDERS, True)
    api_sets = _setting("bool", SETTING_API_SETS, True)
    inputs = _changed_settings()
    if selection is not None:
        inputs += (("Scanned", f"the selection {selection[0]:#x}-{selection[0] + selection[1]:#x}"),)
    scanned_module = source.name if source.kind != "view" else ""

    def work(task: _Task) -> None:
        analysis, notes = adapter.scan_view(
            bv,
            source,
            options=options,
            resolve_forwarders=forwarders,
            use_api_sets=api_sets,
            header_source=header_source,
            progress=task.step,
            is_cancelled=task.is_cancelled,
            inputs=inputs,
            export_progress=task.step,
        )
        for note in problems + notes:
            adapter.get_logger(bv).log_warn(note)
        if problems:
            analysis = replace(analysis, notes=tuple(problems) + analysis.notes)
        adapter.remember_scan(bv, analysis, MODE_REPLACE if selection is not None else MODE_MERGE, scanned_module)
        scanned = replace(source, load_base=analysis.image_base)  # the load base the scan used
        what = f"{scanned.name} " if scanned.kind != "view" and scanned.name else "the module "
        report_title = f"{TITLE}: IAT of {what}at {scanned.load_base:#x}"
        target, link, view_base = _report_target(bv, scanned)
        markdown = render_scan_markdown(analysis, title=report_title, link=link, view_base=view_base)
        text = render_scan_text(analysis, title=report_title, view_base=view_base)
        _on_main_thread(lambda: _report(target, report_title, markdown, text))

    _start(bv, title, work)


@_command("Scan IAT")
def scan_command(bv: Any) -> None:
    _start_scan(bv, "Scan IAT", None)


@_command("Scan IAT in Selection")
def scan_selection_command(bv: Any, address: int, length: int) -> None:
    if not isinstance(length, int) or length < 4:
        raise adapter.AdapterError("select the IAT (at least one pointer-sized slot) first")
    _start_scan(bv, "Scan IAT in Selection", (address, length))


@_command("Scan Module IAT")
def scan_module_command(bv: Any) -> None:
    controller = adapter.debugger_controller(bv)
    if controller is None:
        raise adapter.AdapterError("the debugger is not connected")
    modules = adapter.debugger_modules(controller)
    if not modules:
        raise adapter.AdapterError("the debugger reports no modules")
    choices = _module_labels(modules)
    index = bn.get_choice_input("Module of the debugged process to scan", f"{TITLE}: Scan Module IAT", choices)
    if index is None or not isinstance(index, int) or not 0 <= index < len(modules):
        raise _Cancelled()
    _start_scan(bv, "Scan Module IAT", None, _module_or_own(bv, modules[index]))


@_command("Scan IAT at Address")
def scan_at_address_command(bv: Any) -> None:
    _start_scan(bv, "Scan IAT at Address", None, _address_target(bv, "Scan IAT at Address"))


@_command("Annotate IAT Slots")
def annotate_command(bv: Any) -> None:
    source = adapter.image_source(bv, infer_base=False)
    problems: list[str] = []
    options = options_from_settings(problems=problems)
    header_source = _header_source(problems)
    forwarders = _setting("bool", SETTING_FORWARDERS, True)
    api_sets = _setting("bool", SETTING_API_SETS, True)

    def work(task: _Task) -> None:
        analysis, notes = adapter.scan_view(
            bv,
            source,
            options=options,
            resolve_forwarders=forwarders,
            use_api_sets=api_sets,
            header_source=header_source,
            progress=task.step,
            is_cancelled=task.is_cancelled,
            export_progress=task.step,
        )
        for note in problems + notes:
            adapter.get_logger(bv).log_warn(note)
        if not analysis.entries:
            task.notify(
                "No IAT slots were found, so nothing was named. Run PE Rebuilder > Scan IAT for the details and the "
                "likely causes."
            )
            return
        outcome = adapter.annotate_slots(
            bv, source, analysis.entries, progress=task.step, is_cancelled=task.is_cancelled
        )
        if outcome.cancelled and not outcome.named:
            task.notify("The command was cancelled before any IAT slot was named.")
            return
        if outcome.cancelled:
            text = f"Named {outcome.named} of {outcome.total} IAT slots before the command was cancelled"
        else:
            text = f"Named {outcome.named} IAT slot{'' if outcome.named == 1 else 's'}"
        extras = []
        if outcome.symbols_replaced:
            extras.append(f"{outcome.symbols_replaced} existing symbol(s) renamed")
        if outcome.comments_kept:
            extras.append(f"the IAT line was added to {outcome.comments_kept} existing comment(s)")
        text += f" ({'; '.join(extras)})." if extras else "."
        task.notify(text + (" Undo reverts all of it in one step." if extras or outcome.cancelled else ""))

    _start(bv, "Annotate IAT Slots", work)


# ----------------------------------------------------------- per-view state


def _auto_base(bv: Any) -> str:
    try:
        # No inference here: it reads the whole image, too slow for a command callback.
        source = adapter.image_source(bv, base=None, infer_base=False) if "base" not in adapter.load_state(bv) else None
    except PERebuilderError:
        return "none detected"
    if source is None:
        return "set by hand"
    if source.base_origin == adapter.BASE_PENDING:
        return f"{source.load_base:#x} from its headers, unless its relocated pointers show another"
    return f"{source.load_base:#x}"


@_command("Set Module Base")
def set_base_command(bv: Any) -> None:
    state = adapter.load_state(bv)
    current = f"{state['base']:#x} (set by hand)" if "base" in state else f"{_auto_base(bv)} (detected)"
    live = adapter.debugger_controller(bv) is not None
    scope = (
        "With the debugger connected it selects the module of the process loaded there (or a PE image mapped "
        "there by hand); a module other than this view's own is rebuilt without this view's file, overlay, "
        "import overrides and remembered entry point."
        if live
        else "It becomes the ImageBase of the rebuilt file and the address exports are matched against."
    )
    value = bn.get_address_input(
        f"Address this view's module was loaded at in its process. {scope} Current: {current}.",
        f"{TITLE}: Set Module Base",
    )
    if value is None:
        raise _Cancelled()
    if not isinstance(value, int) or not 0 <= value < 1 << 64:
        raise adapter.AdapterError(f"{value!r} is not an address")
    adapter.save_state(bv, base=value)
    text = f"The module base is now {value:#x}."
    if live:
        controller = adapter.debugger_controller(bv)
        found = next((module for module in adapter.debugger_modules(controller) if module.base == value), None)
        if found is None:
            text += " No module of the debugged process is loaded there; a PE image at that address will be used."
        elif not adapter.is_own_module(bv, found):
            text += (
                f" {found.name} is loaded there, which is not this view's module: the commands rebuild it as another "
                "module of the process, without this view's file, overlay, import overrides and remembered entry point."
            )
    _message(bv, "Set Module Base", text + " PE Rebuilder > Clear Module Base goes back to detecting it.")


@_command("Clear Module Base")
def clear_base_command(bv: Any) -> None:
    adapter.save_state(bv, base=None)
    _message(bv, "Clear Module Base", f"The module base is detected again (now {_auto_base(bv)}).")


@_command("Clear Remembered Entry Point")
def clear_oep_command(bv: Any) -> None:
    adapter.save_state(bv, oep_rva=None, oep=None)
    _message(
        bv,
        "Clear Remembered Entry Point",
        "The remembered entry point was forgotten; Rebuild PE uses the header's AddressOfEntryPoint again.",
    )


@_command("Load Module Map")
def load_map_command(bv: Any) -> None:
    path = _ask_open("Open a PE Rebuilder module map", "Module maps (*.json);;All Files (*)")
    live = adapter.debugger_controller(bv) is not None
    limit = MAX_MODULE_MAP_SIZE

    def work(task: _Task) -> None:
        # Reading and checking a map of up to 64 MiB is too slow for the command callback.
        task.step("reading the module map")
        data = _read_document(path, limit)
        if len(data) > limit:
            raise adapter.AdapterError(f"{path} is larger than {limit} bytes")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise adapter.AdapterError(f"{path} is not UTF-8 text: {exc.reason}") from None
        unchecked: list[str] = []
        count, missing, overlaps = adapter.module_map_report(
            text, path, is_cancelled=task.is_cancelled, unchecked=unchecked
        )
        absolute = os.path.abspath(path)
        adapter.store_text(bv, adapter.MODULE_MAP_KEY, text)
        adapter.save_state(bv, module_map=absolute)
        message = (
            f"Stored the module map {absolute} ({count} module(s)) in this database; later runs use the stored "
            "copy, so moving or editing the file has no effect until it is loaded again."
        )
        if missing:
            listed = ", ".join(missing[:5]) + (f" and {len(missing) - 5} more" if len(missing) > 5 else "")
            message += f" DLL files it names are read on every run; {len(missing)} are missing now: {listed}."
        if unchecked:
            listed = ", ".join(unchecked[:5]) + (f" and {len(unchecked) - 5} more" if len(unchecked) > 5 else "")
            message += f" {len(unchecked)} network or device path(s) were not checked: {listed}."
        if overlaps:
            message += f" Modules overlap: {'; '.join(overlaps[:3])}."
        if live:
            message += " The debugger is connected: until it disconnects, exports are read from the process instead."
        task.notify(message, error=bool(missing))

    _start(bv, "Load Module Map", work)


@_command("Clear Module Map")
def clear_map_command(bv: Any) -> None:
    adapter.store_text(bv, adapter.MODULE_MAP_KEY, None)
    adapter.save_state(bv, module_map=None)
    _message(bv, "Clear Module Map", "The module map was removed from this database.")


@_command("Save Module Map")
def save_map_command(bv: Any) -> None:
    if adapter.debugger_controller(bv) is None:
        raise adapter.AdapterError("the debugger is not connected")
    embed = _setting("bool", SETTING_EMBED_EXPORTS, True)
    forwarders = _setting("bool", SETTING_FORWARDERS, True)
    path = _ask_save("Save the module map as", "Module maps (*.json);;All Files (*)", "modules.json")

    def work(task: _Task) -> None:
        task.step("reading the modules' exports" if embed else "listing the modules")
        notes: list[str] = []
        text = adapter.module_map_from_debugger(
            bv, embed_exports=embed, resolve_forwarders=forwarders, is_cancelled=task.is_cancelled, notes=notes
        )
        adapter.write_output(path, text.encode("utf-8"))
        count = len(json.loads(text)["modules"])
        for note in notes:
            adapter.get_logger(bv).log_warn(note)
        detail = (
            "with the exports read from process memory" if embed else "with paths only; exports are read from the DLL files"
        )
        task.notify(f"Saved {count} module(s) to {path} ({detail}).")

    _start(bv, "Save Module Map", work)


@_command("Load Import Overrides")
def load_overrides_command(bv: Any) -> None:
    path = _ask_open("Open a PE Rebuilder import override file", "Import overrides (*.json);;All Files (*)")

    def work(task: _Task) -> None:
        # Parsing an override file of several MiB is too slow for the command callback.
        task.step("reading the import overrides")
        data = _read_document(path, MAX_OVERRIDES_SIZE)
        overrides = parse_import_overrides(data)
        target = adapter.store_overrides(bv, data.decode("utf-8-sig"), overrides, os.path.abspath(path))
        if target == "this view's module":
            applied = "Rebuild PE and Scan IAT apply them"
        else:
            applied = (
                f"they are for {target}: Rebuild Module..., Rebuild PE at Address... and the scans of {target} "
                "apply them"
            )
        task.notify(
            f"Stored {len(overrides.imports)} slot override(s) and {len(overrides.dropped)} drop(s) ({overrides.mode} "
            f"mode) from {path}; {applied} until PE Rebuilder > Clear Import Overrides."
        )

    _start(bv, "Load Import Overrides", work)


@_command("Clear Import Overrides")
def clear_overrides_command(bv: Any) -> None:
    others = adapter.overridden_modules(bv)
    adapter.clear_overrides(bv)
    text = "The import overrides were removed from this database"
    text += f" (also those for {', '.join(others)})." if others else "."
    _message(bv, "Clear Import Overrides", text)


@_command("Save Last Scan as Import Overrides")
def save_overrides_command(bv: Any) -> None:
    found = adapter.last_scan(bv)
    if found is None:
        raise adapter.AdapterError("run Scan IAT (or Scan IAT in Selection) first")
    analysis, mode = found
    module = adapter.last_scan_module(bv)
    text = dump_import_overrides(analysis.entries, unresolved=analysis.unresolved, mode=mode, module=module)
    stem = os.path.splitext(module)[0] + "_" if module else ""
    path = _ask_save(
        "Save the import overrides as", "Import overrides (*.json);;All Files (*)", f"{stem}import_overrides.json"
    )
    adapter.write_output(path, text.encode("utf-8"))
    _message(
        bv,
        "Save Import Overrides",
        f"Saved {len(analysis.entries)} slot(s) ({mode} mode) and {len(analysis.unresolved)} unresolved slot(s) for "
        f"reference" + (f" of {module}" if module else "") + f" to {path}. Edit it, then load it with PE Rebuilder > "
        "Load Import Overrides...",
    )


# ---------------------------------------------------------------- predicates


@_guard
def _pe_like(bv: Any, *args: Any) -> bool:
    return adapter.looks_like_pe(bv) or adapter.debugger_controller(bv) is not None


@_guard
def _debugging(bv: Any, *args: Any) -> bool:
    return adapter.debugger_controller(bv) is not None


@_guard
def _selection(bv: Any, address: int, length: int) -> bool:
    return isinstance(length, int) and length >= 4 and bool(_pe_like(bv))


@_guard
def _has_module_map(bv: Any) -> bool:
    return "module_map" in adapter.load_state(bv)


@_guard
def _has_overrides(bv: Any) -> bool:
    return adapter.has_overrides(bv)


@_guard
def _has_base(bv: Any) -> bool:
    return "base" in adapter.load_state(bv)


@_guard
def _has_oep(bv: Any) -> bool:
    state = adapter.load_state(bv)
    return "oep_rva" in state or "oep" in state


@_guard
def _has_last_scan(bv: Any) -> bool:
    return adapter.last_scan(bv) is not None


# -------------------------------------------------------------- registration


def command_table() -> list[tuple[str, str, str, Callable[..., None], Optional[Callable[..., bool]]]]:
    """``(kind, name, description, action, is_valid)`` for every command."""
    return [
        ("global", MENU + "Rebuild PE...", "Dump the module, rebuild its imports from the IAT and save a PE file",
         rebuild_command, _pe_like),
        ("address", MENU + "Rebuild PE with Entry Point Here...",
         "Rebuild the PE file with the selected address as its entry point (remembered for this file)",
         rebuild_with_oep_here, _pe_like),
        ("global", MENU + "Rebuild PE with Current IP as Entry Point...",
         "Rebuild the PE file with the debugger's instruction pointer as its entry point", rebuild_at_ip_command,
         _debugging),
        ("global", MENU + "Rebuild Module...", "Pick a module of the debugged process and rebuild it",
         rebuild_module_command, _debugging),
        ("global", MENU + "Rebuild PE at Address...",
         "Rebuild a PE image found at an address, for example one a loader mapped by hand", rebuild_at_address_command,
         None),
        ("global", MENU + "Dump Image Without Rebuilding Imports...",
         "Convert the module's memory image to a PE file and keep its import directory", dump_command, _pe_like),
        ("global", MENU + "Scan IAT", "List the IAT slots found in the module's memory image", scan_command, _pe_like),
        ("range", MENU + "Scan IAT in Selection", "List the IAT slots in the selected range (a manual IAT)",
         scan_selection_command, _selection),
        ("global", MENU + "Scan Module IAT...", "List the IAT slots of a module of the debugged process",
         scan_module_command, _debugging),
        ("global", MENU + "Scan IAT at Address...",
         "List the IAT slots of a PE image found at an address, for example one a loader mapped by hand",
         scan_at_address_command, None),
        ("global", MENU + "Save Last Scan as Import Overrides...",
         "Save the last scan's slots as an editable import override file", save_overrides_command, _has_last_scan),
        ("global", MENU + "Load Import Overrides...", "Correct, add or drop IAT slots with an import override file",
         load_overrides_command, _pe_like),
        ("global", MENU + "Clear Import Overrides", "Stop applying the import override file of this database",
         clear_overrides_command, _has_overrides),
        ("global", MENU + "Annotate IAT Slots", "Name every IAT slot found in the module after the function it points to",
         annotate_command, _pe_like),
        ("global", MENU + "Set Module Base...", "Set the address this view's module was loaded at",
         set_base_command, _pe_like),
        ("global", MENU + "Clear Module Base", "Detect the module base again", clear_base_command, _has_base),
        ("global", MENU + "Clear Remembered Entry Point", "Forget the entry point picked in an earlier rebuild",
         clear_oep_command, _has_oep),
        ("global", MENU + "Load Module Map...", "Use a module map (JSON) for exports when no debugger is connected",
         load_map_command, _pe_like),
        ("global", MENU + "Clear Module Map", "Stop using the module map of this database", clear_map_command,
         _has_module_map),
        ("global", MENU + "Save Module Map from Debugger...",
         "Save the debugged process's modules and their exports as a module map", save_map_command, _debugging),
    ]


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        # register_setting returns False for a key another copy of the plugin (a second install,
        # or a reload under another package name) already registered: that is not a failure.
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.get_logger().log_warn(f"could not register setting {key}")


def register() -> bool:
    """Register settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    for kind, name, description, action, is_valid in command_table():
        if kind == "address":
            bn.PluginCommand.register_for_address(name, description, action, is_valid)
        elif kind == "range":
            bn.PluginCommand.register_for_range(name, description, action, is_valid)
        else:
            bn.PluginCommand.register(name, description, action, is_valid)
    return True
