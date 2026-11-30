"""Test configuration: the fake ``binaryninja`` package must win over any real one."""

from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
FAKE_DIR = os.path.join(TESTS_DIR, "fake_binaryninja")

# Order matters: this runs before any test module imports the plugin.
for _path in (TESTS_DIR, REPO_ROOT, FAKE_DIR):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)
for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]

import binaryninja  # noqa: E402  (the fake, by construction)
import pytest  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "the real binaryninja module was imported"


@pytest.fixture(autouse=True)
def _fresh_fake_api():
    """Every test starts with an empty fake API state."""
    binaryninja.reset()
    yield
    binaryninja.reset()


@pytest.fixture
def bn():
    return binaryninja
