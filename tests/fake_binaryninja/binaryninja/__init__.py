"""A small, inspectable stand-in for the Binary Ninja Python API.

Only the parts PE Rebuilder uses are modelled, with the signatures and enum
values of the real API (``binaryninja`` 5.x).  Everything records what happened
so tests can assert on it.
"""

from __future__ import annotations

import bisect
import contextlib
import enum
import itertools
import json
import uuid
from typing import Any, Callable, Iterator, Optional

from . import log
from .log import log_alert, log_debug, log_error, log_info, log_warn

FAKE = True

__all__ = [
    "BackgroundTask",
    "BackgroundTaskThread",
    "BinaryView",
    "FakeArchitecture",
    "FakeBinaryView",
    "FakeFileMetadata",
    "FakeSection",
    "FakeSegment",
    "FileMetadata",
    "HighlightStandardColor",
    "LogLevel",
    "MessageBoxButtonResult",
    "MessageBoxButtonSet",
    "MessageBoxIcon",
    "PluginCommand",
    "Settings",
    "SettingsScope",
    "Symbol",
    "SymbolBinding",
    "SymbolType",
    "core_ui_enabled",
    "execute_on_main_thread",
    "execute_on_main_thread_and_wait",
    "get_address_input",
    "get_choice_input",
    "get_open_filename_input",
    "get_save_filename_input",
    "get_text_line_input",
    "is_main_thread",
    "log",
    "log_alert",
    "log_debug",
    "log_error",
    "log_info",
    "log_warn",
    "queue_answers",
    "reset",
    "run_progress_dialog",
    "set_ui_enabled",
    "show_markdown_report",
    "show_message_box",
    "show_plain_text_report",
]


# --------------------------------------------------------------------- enums


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class LogLevel(enum.IntEnum):
    DebugLog = 0
    InfoLog = 1
    WarningLog = 2
    ErrorLog = 3
    AlertLog = 4


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ------------------------------------------------------------------- UI state

_ui_enabled = True
main_thread_calls: list[Callable[[], Any]] = []


def core_ui_enabled() -> bool:
    return _ui_enabled


def set_ui_enabled(value: bool) -> None:
    global _ui_enabled
    _ui_enabled = bool(value)


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    main_thread_calls.append(func)
    func()


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    main_thread_calls.append(func)
    func()


def is_main_thread() -> bool:
    return True


# ------------------------------------------------------------- PluginCommand


class PluginCommand:
    """Records registrations in ``PluginCommand.registered``."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("name must be a non-empty str")
        if not isinstance(description, str):
            raise TypeError("description must be a str")
        if not callable(action):
            raise TypeError("action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._record("global", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Any, is_valid: Any = None) -> None:
        cls._record("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> list[str]:
        return [entry["name"] for entry in cls.registered]

    @classmethod
    def find(cls, name: str) -> dict[str, Any]:
        for entry in cls.registered:
            if entry["name"] == name:
                return entry
        raise KeyError(name)

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# ------------------------------------------------------------------ Settings


class Settings:
    """Dict-backed settings shared by every instance (like the default schema)."""

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}
    _types = {"array", "boolean", "number", "string", "object"}

    def __init__(self, instance_id: Optional[str] = None) -> None:
        self.instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            return False
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if not isinstance(key, str) or "." not in key or key in Settings.schema:
            return False
        if key.split(".", 1)[0] not in Settings.groups:
            return False
        try:
            parsed = json.loads(properties)
        except (TypeError, ValueError):
            return False
        if not isinstance(parsed, dict):
            return False
        if not all(isinstance(parsed.get(field), str) for field in ("title", "type", "description")):
            return False
        if parsed["type"] not in self._types:
            return False
        Settings.schema[key] = parsed
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, fallback: Any) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, False))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, 0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, ""))

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    @classmethod
    def reset(cls) -> None:
        cls.groups.clear()
        cls.schema.clear()
        cls.values.clear()


# ----------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self._progress_text = initial_progress_text
        self.progress_history = [initial_progress_text]
        self.can_cancel = can_cancel
        self._cancelled = False
        self.finished = False

    @property
    def progress(self) -> str:
        return self._progress_text

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress_text = str(value)
        self.progress_history.append(self._progress_text)
        limit = BackgroundTaskThread.cancel_after_updates
        if limit is not None and len(self.progress_history) - 1 >= limit:
            self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self._cancelled = True

    def cancel(self) -> None:
        self._cancelled = True

    def finish(self) -> None:
        self.finished = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests stay deterministic."""

    started: list[BackgroundTaskThread] = []
    cancel_after_updates: Optional[int] = None
    """Test hook: mark tasks cancelled after this many progress updates."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# --------------------------------------------------------------- interaction

_answers: dict[str, list[Any]] = {}
interaction_calls: list[tuple[str, tuple[Any, ...]]] = []
reports: list[dict[str, Any]] = []
message_boxes: list[dict[str, Any]] = []


def queue_answers(function_name: str, *values: Any) -> None:
    """Script the next return values of an interaction function."""
    _answers.setdefault(function_name, []).extend(values)


def _answer(function_name: str, default: Any = None) -> Any:
    queue = _answers.get(function_name)
    if queue:
        return queue.pop(0)
    return default


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    interaction_calls.append(("get_text_line_input", (prompt, title)))
    value = _answer("get_text_line_input")
    if isinstance(value, str):
        return value.encode("utf-8")  # the real API returns bytes
    return value


def get_address_input(prompt: str, title: str) -> Optional[int]:
    interaction_calls.append(("get_address_input", (prompt, title)))
    return _answer("get_address_input")


def get_choice_input(prompt: str, title: str, choices: list[str]) -> Optional[int]:
    for choice in choices:
        str(choice).encode("charmap")
    interaction_calls.append(("get_choice_input", (prompt, title, list(choices))))
    return _answer("get_choice_input")


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    interaction_calls.append(("get_open_filename_input", (prompt, ext)))
    return _answer("get_open_filename_input")


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    interaction_calls.append(("get_save_filename_input", (prompt, ext, default_name)))
    return _answer("get_save_filename_input")


def _cstr(value: Any) -> Any:
    """Like the real ``_binaryninjacore.cstr``: strings cross into the core
    encoded as strict UTF-8 (a lone surrogate raises UnicodeEncodeError)."""
    if isinstance(value, str):
        value.encode("utf-8")
    return value


progress_dialogs: list[str] = []
progress_cancelled = False
"""Set to make the progress callback of :func:`run_progress_dialog` report a cancel."""


def run_progress_dialog(title: str, can_cancel: bool, task: Callable[[Callable[[int, int], bool]], None]) -> bool:
    """Mirror of ``binaryninja.interaction.run_progress_dialog`` (run synchronously)."""
    progress_dialogs.append(title)
    task(lambda current, maximum: not progress_cancelled)
    return not progress_cancelled


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    _cstr(title)
    _cstr(text)
    message_boxes.append({"title": title, "text": text, "buttons": buttons, "icon": icon})
    default = MessageBoxButtonResult.OKButton if buttons == MessageBoxButtonSet.OKButtonSet else MessageBoxButtonResult.NoButton
    return _answer("show_message_box", default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    reports.append({"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext})


def show_plain_text_report(title: str, contents: str) -> None:
    reports.append({"kind": "text", "title": title, "contents": contents, "plaintext": contents})


# -------------------------------------------------------------------- symbols


class Symbol:
    """Mirror of ``binaryninja.types.Symbol``."""

    def __init__(
        self,
        sym_type: Any,
        addr: int,
        short_name: str,
        full_name: Optional[str] = None,
        raw_name: Optional[str] = None,
        binding: Any = None,
        namespace: Any = None,
        ordinal: int = 0,
    ) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        if not isinstance(addr, int) or addr < 0:
            raise ValueError("symbol address must be a non-negative int")
        if not isinstance(short_name, str):
            raise TypeError("short_name must be a str")
        for name in (short_name, full_name, raw_name):
            _cstr(name)  # BNCreateSymbol passes every name through cstr
        self.type = SymbolType(sym_type)
        self.address = addr
        self.short_name = short_name
        self.full_name = short_name if full_name is None else full_name
        self.raw_name = self.full_name if raw_name is None else raw_name
        self.binding = SymbolBinding.NoBinding if binding is None else binding
        self.namespace = namespace
        self.ordinal = ordinal

    @property
    def name(self) -> str:
        return self.full_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.full_name!r} @ {self.address:#x}>"


# ------------------------------------------------------------- binary views


class FakeArchitecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size
        self.default_int_size = 4


class FakeSegment:
    def __init__(self, start: int, length: int, *, readable: bool = True, writable: bool = False, executable: bool = False) -> None:
        self.start = start
        self.length = length
        self.end = start + length
        self.readable = readable
        self.writable = writable
        self.executable = executable

    def __contains__(self, addr: int) -> bool:
        return self.start <= addr < self.end

    def __repr__(self) -> str:
        return f"<segment: {self.start:#x}-{self.end:#x}>"


class FakeSection:
    def __init__(self, name: str, start: int, length: int) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.end = start + length


class FakeFileMetadata:
    """File metadata with an undo journal for symbol and comment changes."""

    _sessions = itertools.count(1)

    def __init__(self, filename: str = "", original_filename: Optional[str] = None) -> None:
        self.filename = filename
        self.original_filename = filename if original_filename is None else original_filename
        self.session_id = next(FakeFileMetadata._sessions)
        self.raw: Optional[FakeBinaryView] = None
        self.events: list[tuple[str, str]] = []
        self._journal: Optional[list[Callable[[], None]]] = None
        self._journal_id: Optional[str] = None
        self.undo_stack: list[list[Callable[[], None]]] = []

    def _record(self, undo: Callable[[], None]) -> None:
        if self._journal is not None:
            self._journal.append(undo)
        else:
            self.undo_stack.append([undo])

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        if self._journal is not None:
            raise RuntimeError("the fake does not support nested undo actions")
        self._journal = []
        self._journal_id = uuid.uuid4().hex
        self.events.append(("begin", self._journal_id))
        return self._journal_id

    def _check(self, state: Optional[str]) -> None:
        if self._journal is None:
            raise RuntimeError("no undo actions in progress")
        if state is not None and state != self._journal_id:
            raise ValueError("unknown undo state")

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self._check(id)
        assert self._journal is not None and self._journal_id is not None
        if self._journal:
            self.undo_stack.append(self._journal)
        self.events.append(("commit", self._journal_id))
        self._journal = None
        self._journal_id = None

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        self._check(id)
        assert self._journal is not None and self._journal_id is not None
        for undo in reversed(self._journal):
            undo()
        self.events.append(("revert", self._journal_id))
        self._journal = None
        self._journal_id = None

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[str]:
        state = self.begin_undo_actions(False)
        try:
            yield state
            self.commit_undo_actions(state)
        except Exception:
            self.revert_undo_actions(state)
            raise

    def undo(self) -> bool:
        if not self.undo_stack:
            return False
        for undo in reversed(self.undo_stack.pop()):
            undo()
        return True


class FakeBinaryView:
    """A view over sparse memory regions.

    ``regions`` are ``(address, bytes)`` pairs; reading stops at the first
    unmapped byte, like ``BinaryView.read`` returns at most the readable bytes.
    """

    def __init__(
        self,
        regions: Any = (),
        *,
        file: Optional[FakeFileMetadata] = None,
        parent: Optional[FakeBinaryView] = None,
        view_type: str = "PE",
        image_base: Optional[int] = None,
        entry_point: int = 0,
        address_size: int = 8,
        read_error: Optional[Exception] = None,
    ) -> None:
        self.file = file if file is not None else (parent.file if parent is not None else FakeFileMetadata())
        self._parent = parent
        self.view_type = view_type
        self.arch = FakeArchitecture("x86_64" if address_size == 8 else "x86", address_size)
        self.address_size = address_size
        self._regions: list[tuple[int, bytearray]] = sorted(
            ((start, bytearray(data)) for start, data in regions), key=lambda item: item[0]
        )
        self._starts = [start for start, _ in self._regions]
        self._image_base = image_base
        self.entry_point = entry_point
        self.read_error = read_error
        self.reads: list[tuple[int, int]] = []
        self.metadata_store: dict[str, Any] = {}
        self.symbols: dict[int, Symbol] = {}
        self.comments: dict[int, str] = {}
        self.functions: list[Any] = []
        self.sections: dict[str, FakeSection] = {}
        if self.file.raw is None and view_type == "Raw":
            self.file.raw = self

    def __repr__(self) -> str:
        return f"<FakeBinaryView {self.view_type} {self.start:#x}-{self.end:#x}>"

    # -- geometry --------------------------------------------------------------

    @property
    def parent_view(self) -> Optional[FakeBinaryView]:
        return self._parent

    @property
    def segments(self) -> list[FakeSegment]:
        return [FakeSegment(start, len(data)) for start, data in self._regions]

    @property
    def start(self) -> int:
        return self._regions[0][0] if self._regions else 0

    @property
    def end(self) -> int:
        return max((start + len(data) for start, data in self._regions), default=0)

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def image_base(self) -> int:
        return self.start if self._image_base is None else self._image_base

    def add_section(self, name: str, start: int, length: int) -> None:
        self.sections[name] = FakeSection(name, start, length)

    # -- memory ----------------------------------------------------------------

    def _locate(self, addr: int) -> Optional[tuple[int, bytearray]]:
        index = bisect.bisect_right(self._starts, addr) - 1
        if index < 0:
            return None
        start, data = self._regions[index]
        if addr < start + len(data):
            return start, data
        return None

    def read(self, addr: int, length: int) -> bytes:
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        self.reads.append((addr, length))
        if self.read_error is not None:
            raise self.read_error
        out = bytearray()
        position, end = addr, addr + length
        while position < end:
            found = self._locate(position)
            if found is None:
                break
            start, data = found
            take = min(end, start + len(data)) - position
            out += data[position - start : position - start + take]
            position += take
        return bytes(out)

    def write(self, addr: int, data: Any) -> int:
        payload = bytes(data)
        written = 0
        for index, byte in enumerate(payload):
            found = self._locate(addr + index)
            if found is None:
                break
            start, region = found
            region[addr + index - start] = byte
            written += 1
        return written

    def is_valid_offset(self, addr: int) -> bool:
        return self._locate(addr) is not None

    # -- symbols and comments ------------------------------------------------------

    def define_user_symbol(self, sym: Symbol) -> None:
        if not isinstance(sym, Symbol):
            raise TypeError("define_user_symbol expects a Symbol")
        previous = self.symbols.get(sym.address)
        self.symbols[sym.address] = sym

        def undo() -> None:
            if previous is None:
                self.symbols.pop(sym.address, None)
            else:
                self.symbols[sym.address] = previous

        self.file._record(undo)

    def undefine_user_symbol(self, sym: Symbol) -> None:
        self.symbols.pop(sym.address, None)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        return self.symbols.get(addr)

    def set_comment_at(self, addr: int, comment: str) -> None:
        if not isinstance(comment, str):
            raise TypeError("comment must be a str")
        _cstr(comment)
        previous = self.comments.get(addr)
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

        def undo() -> None:
            if previous is None:
                self.comments.pop(addr, None)
            else:
                self.comments[addr] = previous

        self.file._record(undo)

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    # -- reports --------------------------------------------------------------------

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        """Like ``BinaryView.show_markdown_report``: links navigate in this view."""
        reports.append({"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext, "view": self})

    # -- metadata and undo ------------------------------------------------------------

    def store_metadata(self, key: str, md: Any, isAuto: bool = False) -> None:
        if not isinstance(key, str):
            raise TypeError("key must be a str")
        if not isinstance(md, (str, int, float, bool, bytes, list, dict)):
            raise TypeError(f"cannot store {type(md).__name__} as metadata")
        self.metadata_store[key] = md

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata_store:
            raise KeyError(key)
        return self.metadata_store[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata_store.pop(key, None)

    def undoable_transaction(self) -> Any:
        return self.file.undoable_transaction()

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        return self.file.begin_undo_actions(anonymous_allowed)

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.file.commit_undo_actions(id)

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        self.file.revert_undo_actions(id)

    def undo(self) -> bool:
        return self.file.undo()


BinaryView = FakeBinaryView
FileMetadata = FakeFileMetadata


def reset() -> None:
    """Forget every registration, answer, report and log message."""
    from . import debugger

    PluginCommand.reset()
    Settings.reset()
    BackgroundTaskThread.started.clear()
    BackgroundTaskThread.cancel_after_updates = None
    _answers.clear()
    interaction_calls.clear()
    reports.clear()
    message_boxes.clear()
    progress_dialogs.clear()
    global progress_cancelled
    progress_cancelled = False
    main_thread_calls.clear()
    log.reset()
    debugger.reset()
    set_ui_enabled(True)
