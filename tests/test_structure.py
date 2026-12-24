"""Engineering rules, checked on the source code itself."""

from __future__ import annotations

import ast
import importlib
import os
import struct
import sys
import types
import typing

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "pe_rebuilder")
CORE = os.path.join(PACKAGE, "core")

STDLIB = set(getattr(sys, "stdlib_module_names", ())) or {
    "__future__", "array", "bisect", "contextlib", "dataclasses", "functools", "json", "re", "struct", "sys", "types",
    "typing",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc", "requests",
    "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio",
}
FORBIDDEN_OS = {"system", "popen", "spawnl", "spawnv", "execv", "execve", "execl", "startfile", "fork", "remove",
                "unlink", "rmdir", "removedirs"}
DELETE_ALLOWED = {(os.path.join(PACKAGE, "bn_adapter.py"), "_discard_temporary")}
"""The one place that deletes a file: the temporary file write_output itself created."""


def _sources(directory: str) -> list[str]:
    result = []
    for folder, _, files in os.walk(directory):
        result += [os.path.join(folder, name) for name in files if name.endswith(".py")]
    return sorted(result)


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


PACKAGE_SOURCES = _sources(PACKAGE) + [os.path.join(ROOT, "__init__.py")]
CORE_SOURCES = _sources(CORE)


def _imports(tree: ast.Module) -> list[tuple[int, str]]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(0, alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append((node.level, node.module or ""))
    return found


@pytest.mark.parametrize("path", CORE_SOURCES, ids=os.path.basename)
def test_core_uses_only_the_standard_library(path):
    for level, name in _imports(_tree(path)):
        if level:
            continue  # relative import inside the core
        top = name.split(".")[0]
        assert top != "binaryninja", f"{path} imports binaryninja"
        assert top in STDLIB, f"{path} imports the non-standard module {name}"


@pytest.mark.parametrize("path", PACKAGE_SOURCES, ids=os.path.relpath)
def test_imports_within_the_plugin_are_relative(path):
    for level, name in _imports(_tree(path)):
        if level == 0:
            assert name.split(".")[0] != "pe_rebuilder", f"{path} hardcodes the package name"


def _os_attributes(tree: ast.AST) -> list[tuple[str, ast.Attribute]]:
    """``(innermost enclosing function name or "", node)`` for every ``os.<name>``
    attribute (a call or any other use) in ``tree``."""
    found: list[tuple[str, ast.Attribute]] = []

    def visit(node: ast.AST, function: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else function
            if isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name) and child.value.id == "os":
                found.append((inner, child))
            visit(child, inner)

    visit(tree, "")
    return found


def _forbidden_os_uses(path: str, tree: ast.AST) -> list[tuple[str, str, str]]:
    return [(path, function, node.attr) for function, node in _os_attributes(tree) if node.attr in FORBIDDEN_OS]


@pytest.mark.parametrize("path", PACKAGE_SOURCES, ids=os.path.relpath)
def test_no_dangerous_calls_or_modules(path):
    tree = _tree(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path} calls {node.func.id}"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in ("unlink", "rmtree"), f"{path}:{node.lineno} deletes files"
        if isinstance(node, ast.ImportFrom) and node.module in ("os", "shutil"):
            names = {alias.name for alias in node.names}
            assert not names & (FORBIDDEN_OS | {"rmtree", "*"}), f"{path} imports {names} from {node.module}"
    for _, function, attribute in _forbidden_os_uses(path, tree):
        assert (path, function) in DELETE_ALLOWED, f"{path}: {function or 'module level'} uses os.{attribute}"
    for _, name in _imports(tree):
        assert name.split(".")[0] not in FORBIDDEN_MODULES, f"{path} imports {name}"


def test_the_only_file_deletion_is_the_allowlisted_helper():
    """The forbidden-call check really sees os.remove/os.unlink: the allowlisted
    helper is the only use, and the same call anywhere else is rejected."""
    uses = [use for path in PACKAGE_SOURCES for use in _forbidden_os_uses(path, _tree(path))]
    assert uses == [(os.path.join(PACKAGE, "bn_adapter.py"), "_discard_temporary", "remove")]
    rogue = ast.parse("def cleanup(path):\n    os.unlink(path)\n\n\ndrop = os.remove\n")
    found = _forbidden_os_uses("rogue.py", rogue)
    assert found == [("rogue.py", "cleanup", "unlink"), ("rogue.py", "", "remove")]
    assert not any((path, function) in DELETE_ALLOWED for path, function, _ in found)


def test_the_delete_helper_only_discards_write_outputs_own_temporary_file():
    """The allowlisted helper is called only by write_output, with the path that
    tempfile.mkstemp returned in that call."""
    callers = []
    for path in PACKAGE_SOURCES:
        for function in ast.walk(_tree(path)):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_discard_temporary":
                    callers.append((os.path.basename(path), function.name, ast.unparse(node.args[0])))
    assert callers == [("bn_adapter.py", "write_output", "temporary")]
    write_output = next(
        node for node in ast.walk(_tree(os.path.join(PACKAGE, "bn_adapter.py")))
        if isinstance(node, ast.FunctionDef) and node.name == "write_output"
    )
    sources = [
        ast.unparse(node.value)
        for node in ast.walk(write_output)
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Tuple) and "temporary" in ast.unparse(target) for target in node.targets)
    ]
    assert len(sources) == 1 and sources[0].startswith("tempfile.mkstemp(")
    stores = [
        node for node in ast.walk(write_output)
        if isinstance(node, ast.Name) and node.id == "temporary" and isinstance(node.ctx, ast.Store)
    ]
    assert len(stores) == 1  # bound once, by mkstemp


NEWER_TYPING = {"Self", "override", "TypeAlias", "TypeAliasType", "Never", "LiteralString", "Unpack", "TypeVarTuple"}


@pytest.mark.parametrize("path", PACKAGE_SOURCES, ids=os.path.relpath)
def test_sources_parse_as_python_3_10(path):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source, filename=path, feature_version=(3, 10))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("typing", "typing_extensions"):
            used = {alias.name for alias in node.names} & NEWER_TYPING
            assert not used, f"{path} imports {used} (not in Python 3.10)"
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "typing":
            assert node.attr not in NEWER_TYPING, f"{path} uses typing.{node.attr}"
    for _, name in _imports(tree):
        assert name.split(".")[0] != "tomllib", f"{path} imports tomllib (Python 3.11+)"


@pytest.mark.parametrize("path", _sources(PACKAGE), ids=os.path.relpath)
def test_future_annotations(path):
    tree = _tree(path)
    body = [node for node in tree.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
    if all(isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) for node in body):
        return  # empty, docstring-only or __version__-only module
    futures = [node for node in body if isinstance(node, ast.ImportFrom) and node.module == "__future__"]
    assert futures and futures[0].names[0].name == "annotations", path


@pytest.mark.parametrize("path", CORE_SOURCES, ids=os.path.basename)
def test_core_has_no_global_statements(path):
    for node in ast.walk(_tree(path)):
        assert not isinstance(node, (ast.Global, ast.Nonlocal)), f"{path} rebinds module state"


IMMUTABLE = (int, float, str, bytes, bool, tuple, frozenset, type(None), types.MappingProxyType, struct.Struct, type,
             types.FunctionType, types.BuiltinFunctionType, types.ModuleType)


@pytest.mark.parametrize("path", CORE_SOURCES, ids=os.path.basename)
def test_core_module_globals_are_immutable(path):
    name = "pe_rebuilder.core." + os.path.splitext(os.path.basename(path))[0]
    if name.endswith(".__init__"):
        name = "pe_rebuilder.core"
    module = importlib.import_module(name)
    for attribute, value in vars(module).items():
        if attribute.startswith("__") or attribute in ("annotations",):
            continue
        if isinstance(value, type) or callable(value) or isinstance(value, (typing.TypeVar,)):
            continue
        if type(value).__module__ == "typing" or isinstance(value, types.GenericAlias):
            continue  # type aliases
        assert isinstance(value, IMMUTABLE), f"{name}.{attribute} is a mutable {type(value).__name__}"


def test_entry_point_matches_the_template():
    """Only a missing ``binaryninja`` is tolerated (the folder imported outside
    Binary Ninja); any other ImportError (a broken relative import, a stdlib
    module missing from the embedded Python) is raised, not hidden."""
    with open(os.path.join(ROOT, "__init__.py"), encoding="utf-8") as handle:
        source = handle.read()
    assert "from .pe_rebuilder.plugin import register as _r" in source
    tree = ast.parse(source)
    statements = [node for node in tree.body if not isinstance(node, ast.Expr)]
    assert len(statements) == 1 and isinstance(statements[0], ast.Try)
    (handler,) = statements[0].handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError" and handler.name == "_exc"
    guards = [node for node in handler.body if isinstance(node, ast.If)]
    assert len(guards) == 1 and len(guards[0].body) == 1
    reraise = guards[0].body[0]
    assert isinstance(reraise, ast.Raise) and reraise.exc is None and not guards[0].orelse
    assert "binaryninja" in ast.unparse(guards[0].test) and "__package__" in ast.unparse(guards[0].test)
    assert not any(isinstance(node, ast.Pass) for node in handler.body)


def test_package_version():
    from pe_rebuilder import __version__

    assert __version__ == "1.0.6"


def test_test_layout():
    tests = os.path.join(ROOT, "tests")
    assert os.path.isfile(os.path.join(tests, "fake_binaryninja", "binaryninja", "__init__.py"))
    names = set(os.listdir(tests))
    assert {"conftest.py", "test_adapter.py", "test_manifest.py", "test_registration.py"} <= names
    assert {"test_core_pe_parser.py", "test_core_layout.py", "test_core_iat_scan.py",
            "test_core_import_builder.py", "test_core_writer.py", "test_core_fuzz.py"} <= names


def test_time_budget_asserts_are_opt_in():
    """No assertion compares a clock delta in the default suite: each one is
    inside an ``if os.environ.get("PE_REBUILDER_PERF"):`` block."""
    clocks = {"monotonic", "perf_counter", "process_time", "time"}
    for path in _sources(os.path.join(ROOT, "tests")):
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), path)
        gated: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and "PE_REBUILDER_PERF" in ast.unparse(node.test):
                gated.update(id(child) for statement in node.body for child in ast.walk(statement))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assert) or id(node) in gated:
                continue
            calls = [
                call for call in ast.walk(node.test)
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name) and call.func.value.id == "time" and call.func.attr in clocks
            ]
            assert not calls, f"{os.path.relpath(path, ROOT)}:{node.lineno} asserts a time budget outside PE_REBUILDER_PERF"
