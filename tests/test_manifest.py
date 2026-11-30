"""plugin.json must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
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
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key
    assert set(manifest) == set(REQUIRED)


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["type"] == ["helper"]
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(v, str) and v for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "COM GUID Resolver" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    description = manifest["description"]
    assert description == "Name COM GUIDs and type COM interface pointers"
    assert 0 < len(description) <= 50 and "\n" not in description


def test_long_description_explains_commands_and_limits(manifest):
    from com_guid.plugin import COMMANDS

    text = manifest["longdescription"]
    assert text.startswith("Names the COM GUIDs") and "**Limitations:**" in text and "telemetry" in text
    for _method, name, _description, _action, _check in COMMANDS:
        assert name.replace(" (No Changes)", "").split(" GUIDs and")[0] in text, name
    assert "one undo step" in text and "README" in text


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and version == "1.0.0"
    from com_guid import __version__

    assert __version__ == version


def test_license(manifest):
    assert (ROOT / "LICENSE").read_text(encoding="utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", "pyproject.toml"):
        assert (ROOT / name).is_file(), name
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.pytest.ini_options]" in pyproject
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    package = ROOT / "com_guid"
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py", "core/guid.py",
                 "core/database.py", "core/vtable.py", "core/textguid.py", "data/guids.json.gz",
                 "data/interfaces.json.gz", "data/apis.json.gz", "data/supplement.json", "data/PROVENANCE.md",
                 "data/LICENSE-win32metadata.txt"):
        assert (package / name).is_file(), name


def test_readme_mentions_every_command_and_setting():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    from com_guid.plugin import COMMANDS, SETTINGS

    for _method, name, _description, _action, _check in COMMANDS:
        assert name in readme, name
    for key, _props in SETTINGS:
        assert f"`{key}`" in readme, key


def test_the_number_of_apis_is_stated_the_same_everywhere():
    """README, plugin.json, the setting and the comcalls docstring all say "about N" with N the rounded size of
    API_SPECS (QueryInterface is a method, not an exported API)."""
    from com_guid import plugin
    from com_guid.core import comcalls

    count = len(comcalls.API_SPECS) - 1
    stated = f"{round(count, -2):,}"
    setting = dict(plugin.SETTINGS)["resolveCalls"]["description"]
    manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["longdescription"]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    texts = {"setting": setting, "plugin.json": manifest, "README": readme, "comcalls": comcalls.__doc__}
    pattern = re.compile(r"about ([\d,]+) (?:other )?(?:COM APIs|functions|exported functions)|\(about ([\d,]+)\)")
    for where, text in texts.items():
        numbers = {a or b for a, b in pattern.findall(text)}
        assert numbers == {stated}, (where, numbers, stated)
