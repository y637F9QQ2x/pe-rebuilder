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
    "__future__", "array", "bisect", "contextlib", "dataclasses", "json", "struct", "sys", "types", "typing",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "ftplib", "pickle", "marshal", "shelve", "ctypes",
                     "requests", "telnetlib", "smtplib", "multiprocessing"}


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


@pytest.mark.parametrize("path", PACKAGE_SOURCES, ids=os.path.relpath)
def test_no_dangerous_calls_or_modules(path):
    tree = _tree(path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in FORBIDDEN_CALLS, f"{path} calls {node.func.id}"
        if isinstance(node, ast.Attribute) and node.attr in ("system", "popen", "spawnl", "execv"):
            assert not (isinstance(node.value, ast.Name) and node.value.id == "os"), f"{path} uses os.{node.attr}"
    for _, name in _imports(tree):
        assert name.split(".")[0] not in FORBIDDEN_MODULES, f"{path} imports {name}"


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
    with open(os.path.join(ROOT, "__init__.py"), encoding="utf-8") as handle:
        source = handle.read()
    assert "from .pe_rebuilder.plugin import register as _r" in source
    assert "except ImportError:" in source
    tree = ast.parse(source)
    statements = [node for node in tree.body if not isinstance(node, ast.Expr)]
    assert len(statements) == 1 and isinstance(statements[0], ast.Try)


def test_package_version():
    from pe_rebuilder import __version__

    assert __version__ == "1.0.0"


def test_test_layout():
    tests = os.path.join(ROOT, "tests")
    assert os.path.isfile(os.path.join(tests, "fake_binaryninja", "binaryninja", "__init__.py"))
    names = set(os.listdir(tests))
    assert {"conftest.py", "test_adapter.py", "test_manifest.py", "test_registration.py"} <= names
    assert {"test_core_pe_parser.py", "test_core_layout.py", "test_core_iat_scan.py",
            "test_core_import_builder.py", "test_core_writer.py", "test_core_fuzz.py"} <= names
