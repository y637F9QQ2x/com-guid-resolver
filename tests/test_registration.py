"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

import importlib.util
import json
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
MENU = "COM GUID Resolver"
EXPECTED_COMMANDS = {
    f"{MENU}\\Resolve GUIDs and COM Calls": "view",
    f"{MENU}\\Preview GUIDs and COM Calls (No Changes)": "view",
    f"{MENU}\\Resolve COM Calls in Current Function": "function",
    f"{MENU}\\Identify GUID Here": "address",
    f"{MENU}\\Define GUID Here": "address",
    f"{MENU}\\Name GUID Here...": "address",
    f"{MENU}\\Define Common Interface Types": "view",
    f"{MENU}\\Define Interface Type...": "view",
    f"{MENU}\\Search GUID Database...": "view",
    f"{MENU}\\Show GUID Database Summary": "view",
    f"{MENU}\\Remove COM GUID Resolver Annotations": "view",
}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) for c in bn.PluginCommand.registered)
    assert all(c["description"] for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.com_guid.plugin"]
    assert sys.modules[f"{name}.com_guid.bn_adapter"] is plugin.adapter
    assert f"{name}.com_guid.core.guid" in sys.modules  # relative imports resolved inside the package
    assert f"{name}.com_guid.core.vtable" in sys.modules


def test_settings_are_registered_with_valid_schemas(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.com_guid.plugin"]
    settings = bn.Settings()
    for key, props in plugin.SETTINGS:
        full = f"com_guid.{key}"
        assert settings.contains(full), full
        schema = bn.Settings._schema[full]
        assert schema == json.loads(json.dumps(props))
        assert schema["title"] and schema["description"] and "default" in schema
    assert bn.Settings._groups["com_guid"] == MENU


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.com_guid.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.com_guid.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    # Inside Binary Ninja a broken plugin module must show up in the log, not silently drop the commands.
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.com_guid.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    # pytest (--import-mode=importlib) imports the repository's __init__.py as the top-level module
    # "__init__", which has no parent package, so the relative import cannot work there.
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_two_installations_do_not_share_registration_state(unload):
    first = load_entry_point()
    second = load_entry_point()
    unload.extend([first, second])
    assert len(bn.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    summary = commands[f"{MENU}\\Show GUID Database Summary"]
    bv = bn.BinaryView(b"\x00" * 64)
    assert summary["is_valid"](bv) is True and summary["is_valid"](None) is False
    task = summary["action"](bv)
    assert task.text.startswith("# GUID database") and bn.REPORTS and task.can_cancel
    function_command = commands[f"{MENU}\\Resolve COM Calls in Current Function"]
    assert function_command["is_valid"](None, None) is False
    address_command = commands[f"{MENU}\\Define GUID Here"]
    assert address_command["is_valid"](bv, bv.start) is True
    assert address_command["is_valid"](bv, bv.end - 8) is False
    assert address_command["is_valid"](bv, "x") is False
    identify = commands[f"{MENU}\\Identify GUID Here"]
    assert identify["is_valid"](bv, bv.end - 8) is True  # also for addresses without 16 readable bytes
    assert identify["action"](bv, bv.end - 8).text.endswith("there is no GUID text")
    # The wrapper turns exceptions into a log entry instead of propagating into Binary Ninja.
    assert function_command["action"](bv, None) is None
    assert any(level == "error" and "resolve_function failed" in text for level, text, _logger in bn.LOG)
