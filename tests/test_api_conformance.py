"""Keep the fake Binary Ninja API honest: compare it, and the plugin's calls, with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The module is skipped when no installation is
found (always on CI); set ``BN_PYTHON_API`` to the directory that contains
``binaryninja/`` to check a specific installation.
"""

from __future__ import annotations

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest
from binaryninja import debugger as fake_debugger

PACKAGE = Path(__file__).resolve().parent.parent / "pe_rebuilder"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    if os.environ.get("BN_PYTHON_API"):
        yield Path(os.environ["BN_PYTHON_API"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["get_address_input", "get_choice_input", "get_open_filename_input", "get_save_filename_input",
                       "get_text_line_input", "run_progress_dialog", "show_message_box", "show_markdown_report"],
    "__init__.py": ["core_ui_enabled"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address", "register_for_range"],
    ("settings.py", "Settings"): ["__init__", "register_group", "register_setting", "contains", "get_bool",
                                  "get_integer", "get_string", "set_bool", "set_integer", "set_string"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): ["read", "get_symbol_at", "define_user_symbol", "get_comment_at", "set_comment_at",
                                      "query_metadata", "remove_metadata", "undoable_transaction",
                                      "begin_undo_actions", "commit_undo_actions", "revert_undo_actions",
                                      "show_markdown_report"],
    ("types.py", "Symbol"): ["__init__"],
}
FAKE_CLASSES = {"BinaryView": fake.FakeBinaryView}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "length", "view_type", "parent_view", "file", "image_base",
                                      "entry_point", "arch"],
    ("filemetadata.py", "FileMetadata"): ["filename", "original_filename", "session_id", "raw"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled"],
    ("debugger/debuggercontroller.py", "DebuggerController"): ["connected", "data", "modules", "ip", "memory_map",
                                                                "get_reg_value", "execute_backend_command"],
}
ENUMS = ["MessageBoxButtonResult", "MessageBoxButtonSet", "MessageBoxIcon", "SymbolType"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(FAKE_CLASSES.get(cls) or getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    params = _fake_params(method)
    if params and params[0] in ("self", "cls"):
        params = params[1:]
    real_params = [p for p in _real_params(real) if p != "handle"]
    assert params[: len(real_params)] == real_params


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    real = _class(_tree(module), cls)
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    annotated = {n.target.id for n in real.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
    assert name in defined | annotated, f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("cls", ["DebugModule", "DebugMemoryRegion"])
def test_debugger_records(cls):
    """The module and memory region records the adapter reads have the fields
    the fake gives them, in the same order."""
    real = next(n for n in _class(_tree("debugger/debuggercontroller.py"), cls).body
                if isinstance(n, ast.FunctionDef) and n.name == "__init__")
    params = _fake_params(getattr(fake_debugger, cls).__init__)[1:]
    assert params == _real_params(real)


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def test_the_logger_class_exists():
    assert any(isinstance(node, ast.ClassDef) and node.name == "Logger" for node in _tree("log.py").body)


def test_plugin_call_sites_fit_the_real_signatures():
    """Positional and keyword arguments of ``bn.<function>(...)`` calls fit the real parameter lists."""
    targets = {
        "show_message_box": ("interaction.py", None, "show_message_box"),
        "show_markdown_report": ("interaction.py", None, "show_markdown_report"),
        "get_address_input": ("interaction.py", None, "get_address_input"),
        "get_choice_input": ("interaction.py", None, "get_choice_input"),
        "get_open_filename_input": ("interaction.py", None, "get_open_filename_input"),
        "get_save_filename_input": ("interaction.py", None, "get_save_filename_input"),
        "Symbol": ("types.py", "Symbol", "__init__"),
        "Settings": ("settings.py", "Settings", "__init__"),
    }
    seen = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
                    isinstance(node.func.value, ast.Name) and node.func.value.id in ("bn", "binaryninja")):
                continue
            name = node.func.attr
            if name not in targets:
                continue
            seen.add(name)
            module, cls, function = targets[name]
            body = _class(_tree(module), cls).body if cls else _tree(module).body
            real = next(n for n in body if isinstance(n, ast.FunctionDef) and n.name == function)
            params = [p for p in _real_params(real) if p != "handle"]
            assert len(node.args) <= len(params), (name, params)
            assert all(k.arg in params for k in node.keywords), (name, params)
    assert {"show_message_box", "get_save_filename_input", "get_choice_input", "Symbol"} <= seen


def test_store_metadata_is_called_with_key_and_value():
    """The real store_metadata(key, md, flags, isAuto) differs from the fake's
    third parameter; the plugin passes only the key and the value."""
    real = next(n for n in _class(_tree("binaryview.py"), "BinaryView").body
                if isinstance(n, ast.FunctionDef) and n.name == "store_metadata")
    assert _real_params(real)[:2] == ["key", "md"]
    calls = [node for source in SOURCES for node in ast.walk(ast.parse(source.read_text(encoding="utf-8")))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
             and node.func.attr == "store_metadata"]
    assert calls and all(len(call.args) == 2 and not call.keywords for call in calls)
