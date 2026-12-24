"""plugin.json must satisfy the Binary Ninja extension repository rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from pe_rebuilder import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]
SUPERIORITY_WORDS = ("first", "best", "better", "faster", "superior", "unlike")
"""Credit is given without comparing this extension favourably with the tools it follows."""


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), f"{key} has type {type(value).__name__}"
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version(manifest):
    assert manifest["pluginmetadataversion"] == 2


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.fullmatch(version)
    assert version == "1.0.6" == __version__


def test_types(manifest):
    types = manifest["type"]
    assert types and set(types) <= ALLOWED_TYPES
    assert len(types) == len(set(types))
    assert all(isinstance(item, str) for item in types)
    assert types == ["helper"]


def test_api(manifest):
    assert manifest["api"] == ["python3"]


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(isinstance(text, str) and text.strip() for text in instructions.values())
    for platform in PLATFORMS:
        assert instructions[platform] == "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_name(manifest):
    name = manifest["name"]
    assert 1 <= len(name) <= 64 and name.strip() == name
    lowered = name.lower()
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in lowered, f"name must not contain {word!r}"
    assert name == "PE Rebuilder"


def test_descriptions(manifest):
    description = manifest["description"]
    assert 0 < len(description) <= 50 and "\n" not in description
    assert description == "Rebuild a PE file from a memory dump using its IAT"
    long = manifest["longdescription"]
    assert len(long) >= 100  # shown instead of the README, whose relative links would break there
    assert long.startswith("Rebuild a loadable PE file from the memory image of a module")
    assert long.index("## Features") < long.index("## Usage") < long.index("## Prior art")
    assert "Plugins > PE Rebuilder" in long and "\r" not in long
    assert "](LICENSE)" not in long and "](README" not in long  # no relative links
    prior = long[long.index("## Prior art") :]
    for name in ("Scylla", "ImpREC", "pe-sieve", "GPL-3.0", "BSD-2-Clause"):
        assert name in prior, name
    assert "No code from these projects is used; this implementation follows the public" in prior
    assert "not affiliated with or endorsed by" in prior
    for word in SUPERIORITY_WORDS:
        assert not re.search(rf"\b{word}\b", long, re.IGNORECASE), word
    # The commands the long description names exist under these names.
    from pe_rebuilder import plugin

    names = {name.split("\\", 1)[1] for _, name, _, _, _ in plugin.command_table()}
    mentioned = (
        "Rebuild PE with Entry Point Here...",
        "Rebuild PE with Current IP as Entry Point...",
        "Save Module Map from Debugger...",
        "Load Module Map...",
        "Rebuild PE...",
        "Scan IAT",
    )
    for command in mentioned:
        assert f"{command}*" in long and command in names, command


def test_license_matches_license_file(manifest):
    license_info = manifest["license"]
    assert set(license_info) == {"name", "text"}
    assert license_info["name"] == "MIT"
    on_disk = _read("LICENSE").replace("\r\n", "\n")
    assert license_info["text"].replace("\r\n", "\n") == on_disk
    assert on_disk.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n")


def test_author_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    minimum = manifest["minimumbinaryninjaversion"]
    assert isinstance(minimum, int) and not isinstance(minimum, bool)
    assert minimum == 10601


def test_dependencies_are_empty(manifest):
    assert manifest["dependencies"] == {}
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n")
    json.loads(raw)


def test_repository_layout():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", "pyproject.toml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py"):
        assert os.path.isfile(os.path.join(ROOT, "pe_rebuilder", name)), name
    for name in ("pe_parser.py", "layout.py", "iat_scan.py", "import_builder.py", "writer.py"):
        assert os.path.isfile(os.path.join(ROOT, "pe_rebuilder", "core", name)), name


def test_readme_images_use_absolute_urls():
    readme = _read("README.md")
    for target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme):
        assert target.startswith("https://"), target


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def test_coverage_is_enforced():
    text = _read("pyproject.toml")
    assert text.startswith("# PE Rebuilder is a Binary Ninja plugin, not an installable Python distribution.")
    assert 'include = ["pe_rebuilder/core/*"]' in text and "fail_under = 90" in text and "branch = true" in text


def test_line_endings_are_normalized_by_git():
    with open(os.path.join(ROOT, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def test_workflows():
    ci = _read(".github/workflows/ci.yml")
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    assert "os: [ubuntu-latest, windows-latest]" in ci and "fail-fast: false" in ci
    assert "macos" not in ci.lower()
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    release = _read(".github/workflows/release.yml")
    assert "uses: Vector35/plugin_actions@v1" in release and "workflow_dispatch:" in release


def _readme() -> str:
    return _read("README.md")


def test_readme_development_matches_ci():
    readme = _readme()
    development = readme[readme.index("## Development") : readme.index("## License")]
    assert "on Windows and Linux with Python 3.10 to 3.13" in development
    assert "macos" not in development.lower()  # CI has no macOS job
    assert "`PE_REBUILDER_PERF=1`" in development  # the opt-in time budgets are documented


def test_readme_documents_commands_and_settings():
    from pe_rebuilder import plugin

    readme = _readme()
    for _, name, _, _, _ in plugin.command_table():
        assert name.split("\\", 1)[1] in readme, name
    assert "Plugins > PE Rebuilder > Rebuild PE..." in readme
    for key, properties in plugin.SETTINGS:
        assert f"`{key}`" in readme and f"| {properties['title']} |" in readme, key
    for section in ("## Installation", "## Commands", "## Settings", "## Limitations", "## Prior art", "## Development",
                    "## License"):
        assert section in readme, section
    assert "PE_REBUILDER_REAL_BINARIES=1" in readme and "python -m coverage run -m pytest tests/ -v" in readme


def test_readme_credits_prior_art():
    readme = _readme()
    prior = readme[readme.index("## Prior art") : readme.index("## Development")]
    for name in ("Scylla", "ImpREC", "pe-sieve", "GPL-3.0", "BSD-2-Clause", "pefile", "Ero Carrera", "MIT"):
        assert name in prior, name
    assert "No code from these projects is used; this implementation follows the public" in prior
    assert "not affiliated with or endorsed by" in prior
    for word in SUPERIORITY_WORDS:
        assert not re.search(rf"\b{word}\b", prior, re.IGNORECASE), word
    license_section = readme[readme.index("## License") :]
    assert "Vector35" in license_section and "sample_plugin" in license_section  # the copied release workflow


def test_no_byline_or_ai_wording_in_the_readme():
    readme = _readme()
    assert "Kazuma " + "Matsumoto" not in readme  # the name belongs in LICENSE and plugin.json only
    assert readme.rstrip().endswith("MIT, see [LICENSE](LICENSE).")
    lowered = readme.lower()
    for phrase in ("co-authored" + "-by", "generated " + "with", "anthro" + "pic", "clau" + "de"):
        assert phrase not in lowered, phrase


def test_plugin_json_bytes_are_canonical(manifest):
    """plugin.json is written as ``json.dumps(indent=2, ensure_ascii=False)``
    plus one LF, in UTF-8 without a BOM, with no CR anywhere."""
    with open(os.path.join(ROOT, "plugin.json"), "rb") as handle:
        raw = handle.read()
    assert not raw.startswith(b"\xef\xbb\xbf"), "plugin.json has a byte order mark"
    assert b"\r" not in raw, "plugin.json has CR line endings"
    assert raw.decode("utf-8") == json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
