"""The plugin entry point must work under whatever folder name Binary Ninja uses."""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPECTED_COMMANDS = {
    "PE Rebuilder\\Rebuild PE...": "global",
    "PE Rebuilder\\Rebuild PE with Entry Point Here...": "address",
    "PE Rebuilder\\Rebuild PE with Current IP as Entry Point...": "global",
    "PE Rebuilder\\Rebuild Module...": "global",
    "PE Rebuilder\\Rebuild PE at Address...": "global",
    "PE Rebuilder\\Dump Image Without Rebuilding Imports...": "global",
    "PE Rebuilder\\Scan IAT": "global",
    "PE Rebuilder\\Scan IAT in Selection": "range",
    "PE Rebuilder\\Scan Module IAT...": "global",
    "PE Rebuilder\\Scan IAT at Address...": "global",
    "PE Rebuilder\\Save Last Scan as Import Overrides...": "global",
    "PE Rebuilder\\Load Import Overrides...": "global",
    "PE Rebuilder\\Clear Import Overrides": "global",
    "PE Rebuilder\\Annotate IAT Slots": "global",
    "PE Rebuilder\\Set Module Base...": "global",
    "PE Rebuilder\\Clear Module Base": "global",
    "PE Rebuilder\\Clear Remembered Entry Point": "global",
    "PE Rebuilder\\Load Module Map...": "global",
    "PE Rebuilder\\Clear Module Map": "global",
    "PE Rebuilder\\Save Module Map from Debugger...": "global",
}


def _load_root(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def package_name():
    name = "installed_" + uuid.uuid4().hex[:12]
    yield name
    for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
        del sys.modules[key]


def _plugin(package_name: str):
    return sys.modules[f"{package_name}.pe_rebuilder.plugin"]


def test_registers_under_a_random_package_name(package_name):
    _load_root(package_name)
    registered = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)
    plugin = _plugin(package_name)
    assert plugin._REGISTERED is True
    assert bn.Settings.groups == {"pe_rebuilder": "PE Rebuilder"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert not bn.log.find("warn")
    # The modules really live under the random name: nothing was hardcoded.
    assert f"{package_name}.pe_rebuilder.core.rebuild" in sys.modules
    assert f"{package_name}.pe_rebuilder.bn_adapter" in sys.modules


def test_second_register_call_is_a_no_op(package_name):
    _load_root(package_name)
    plugin = _plugin(package_name)
    registered = list(bn.PluginCommand.registered)
    schema = dict(bn.Settings.schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert bn.PluginCommand.registered == registered
    assert bn.Settings.schema == schema


def test_missing_binaryninja_is_tolerated(package_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    _load_root(package_name)  # the ImportError is swallowed by the entry point
    assert bn.PluginCommand.registered == []


def test_other_import_errors_are_not_hidden(package_name, monkeypatch):
    """A broken import inside the plugin must surface, not make the plugin
    silently disappear."""
    monkeypatch.setitem(sys.modules, f"{package_name}.pe_rebuilder.core.rebuild", None)
    with pytest.raises(ImportError):
        _load_root(package_name)
    assert bn.PluginCommand.registered == []


def test_a_second_copy_registers_without_warnings():
    """Two copies of the plugin in one process (an installed one and a clone,
    or a reload under another name) share the settings: the second copy's
    registration finds them already there and logs no warning."""
    first, second = ("installed_" + uuid.uuid4().hex[:12] for _ in range(2))
    try:
        _load_root(first)
        schema = dict(bn.Settings.schema)
        _load_root(second)
        assert bn.Settings.schema == schema and set(schema) == {key for key, _ in _plugin(second).SETTINGS}
        assert not bn.log.find("warn", "could not register setting")
        assert _plugin(first)._REGISTERED is True and _plugin(second)._REGISTERED is True
    finally:
        for key in [key for key in sys.modules if key.split(".")[0] in (first, second)]:
            del sys.modules[key]


def test_settings_schema_is_valid(package_name):
    _load_root(package_name)
    for key, properties in bn.Settings.schema.items():
        assert key.startswith("pe_rebuilder.")
        assert properties["type"] in ("boolean", "number", "string")
        assert "default" in properties and properties["description"].strip()


def test_registered_callbacks_are_guarded(package_name):
    _load_root(package_name)
    bn.set_ui_enabled(False)
    for entry in bn.PluginCommand.registered:
        assert hasattr(entry["action"], "__wrapped__"), entry["name"]
        args = {"address": (object(), 0), "range": (object(), 0, 0x10)}.get(entry["kind"], (object(),))
        if entry["is_valid"] is not None:
            assert entry["is_valid"](*args) is False
        entry["action"](*args)  # a broken view is reported, never raised
    assert bn.log.find("error")


def test_registration_of_a_failing_setting_is_logged(package_name, monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    _load_root(package_name)
    assert len(bn.log.find("warn", "could not register setting")) == len(_plugin(package_name).SETTINGS)
