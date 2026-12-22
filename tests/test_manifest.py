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
INSTALL_TEXT = "Install via the Extension Manager (Plugins > Manage Extensions)."
PYPROJECT_HEADER = "# COM GUID Resolver is a Binary Ninja plugin, not an installable Python distribution."
MAX_FIXTURE_BYTES = 64 * 1024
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
    assert set(manifest["installinstructions"].values()) == {INSTALL_TEXT}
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
    assert VERSION_RE.match(version) and version == "1.0.5"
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
    assert pyproject.splitlines()[0] == PYPROJECT_HEADER
    assert pyproject.splitlines()[1] == "# This file only configures the development tools."
    report = pyproject.split("[tool.coverage.report]", 1)[1]
    assert "fail_under = 90" in report and 'include = ["com_guid/core/*"]' in report  # CI's coverage step enforces
    assert 'source = ["com_guid"]' in pyproject and "branch = true" in pyproject
    package = ROOT / "com_guid"
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "storage.py", "core/__init__.py", "core/guid.py",
                 "core/database.py", "core/vtable.py", "core/textguid.py", "data/guids.json.gz",
                 "data/interfaces.json.gz", "data/apis.json.gz", "data/supplement.json", "data/PROVENANCE.md",
                 "data/LICENSE-win32metadata.txt"):
        assert (package / name).is_file(), name


def test_readme_mentions_every_command_and_setting():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    from com_guid.plugin import COMMANDS, SETTINGS

    for _method, name, _description, _action, _check in COMMANDS:
        assert name in readme, name
    for key, props in SETTINGS:
        assert f"`{key}`" in readme, key
        assert f"| `{key}` | {props['title']} |" in readme, props["title"]  # the Settings table names the title
    for variable in ("COM_GUID_WINMD", "COM_GUID_REAL_REGISTRY", "BN_PYTHON_API"):  # opt-in test variables
        assert f"| `{variable}` |" in readme, variable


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


# --------------------------------------------------------------------------- engineering rules


def test_gitattributes_forces_lf():
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"


def test_ci_matrix_and_release_workflow():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "fail-fast: false" in ci
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci  # macOS runners are scarce; never queue a macOS job
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release


def test_readme_has_no_ai_wording_or_byline(manifest):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    # Spelled in pieces so that this file does not contain the phrases it looks for.
    phrases = ("Clau" + "de", "Anthro" + "pic", "Generated" + " with", "Co-Authored" + "-By",
               "by " + manifest["author"], "Author" + ":", "Created" + " by")
    for phrase in phrases:
        assert phrase.lower() not in readme.lower(), phrase


def test_test_fixtures_are_small():
    """Fixtures are generated by the tests or kept under 64 KiB (larger snapshots are stored gzip-compressed)."""
    files = [path for path in (ROOT / "tests" / "data").rglob("*") if path.is_file()]
    assert files
    for path in files:
        assert path.stat().st_size <= MAX_FIXTURE_BYTES, (path.name, path.stat().st_size)


def test_every_fixture_and_data_file_has_its_provenance_recorded():
    fixtures = ROOT / "tests" / "data"
    record = (fixtures / "PROVENANCE.md").read_text(encoding="utf-8")
    for path in fixtures.iterdir():
        if path.is_file() and path.name != "PROVENANCE.md":
            assert f"`{path.name}`" in record, path.name
    assert "LICENSE-win32metadata.txt" in record and "MIT" in record
    data = ROOT / "com_guid" / "data"
    provenance = (data / "PROVENANCE.md").read_text(encoding="utf-8")
    for path in data.iterdir():
        if path.is_file() and path.suffix in (".gz", ".json"):
            assert f"`{path.name}`" in provenance, path.name
    notice = (data / "LICENSE-win32metadata.txt").read_text(encoding="utf-8")
    for name in ("guids.json.gz", "interfaces.json.gz", "apis.json.gz", "win32metadata_vtables.json",
                 "win32metadata_apis.json.gz"):
        assert name in notice, name  # the notice covers every file generated from win32metadata


# --------------------------------------------------------------------------- credit, license line, paths

PRIOR_ART = ("COMpanion", "Vector 35", "COM Helper", "Hex-Rays", "ComIDA", "Airbus CERT", "COM-Code-Helper",
             "Frank Boldewin", "r2com", "Ghidra", "National Security Agency", "win32metadata", "Microsoft")


def _section(readme, heading):
    start = readme.index(f"\n## {heading}\n")
    end = readme.find("\n## ", start + 1)
    return readme[start:end if end >= 0 else len(readme)]


def test_readme_credits_prior_art_humbly():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.index("\n## Limitations\n") < readme.index("\n## Prior art\n") < readme.index("\n## Development\n")
    flat = " ".join(_section(readme, "Prior art").split())
    for name in PRIOR_ART:
        assert name in flat, name
    assert "No code from these projects is used; this implementation follows the public" in flat
    assert "not affiliated with or endorsed by" in flat
    for word in ("first", "only", "best", "better", "faster", "superior", "unlike"):  # no claims of superiority
        assert not re.search(rf"\b{word}\b", flat, re.IGNORECASE), word


def test_long_description_credits_prior_art(manifest):
    text = manifest["longdescription"]
    assert "**Prior art:**" in text and "COMpanion" in text and "win32metadata (MIT)" in text and "r2com" in text
    assert "uses no code from them" in text


def test_readme_ends_with_the_license_line():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.endswith("\n\nMIT, see [LICENSE](LICENSE).\n")
    section = " ".join(_section(readme, "License").split())
    assert "com_guid/data/LICENSE-win32metadata.txt" in section and "tests/data/PROVENANCE.md" in section
    assert "Copyright (c) Microsoft Corporation" in section


def _shipped_text_files():
    skipped = {".git", "__pycache__", ".pytest_cache", "htmlcov"}
    for path in sorted(ROOT.rglob("*")):
        parts = set(path.relative_to(ROOT).parts)
        if path.is_file() and not parts & skipped and path.suffix != ".gz" and path.name != ".coverage":
            yield path


def test_no_personal_or_machine_paths_in_shipped_files():
    # A drive letter followed by a user or tools folder, or a Unix home directory.
    pattern = re.compile(r"\b[A-Za-z]:[\\/]{1,2}(?:Users|Tools|Documents and Settings)[\\/]"
                         r"|(?<![\w.])/(?:home|Users)/\w", re.IGNORECASE)
    files = list(_shipped_text_files())
    assert len(files) > 20
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        match = pattern.search(text)
        assert match is None, (str(path.relative_to(ROOT)), match.group(0) if match else None)
