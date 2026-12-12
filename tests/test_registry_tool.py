"""tools/registry_db.py: exporting HKEY_CLASSES_ROOT registrations as a com-guid-database file."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

from com_guid import storage
from com_guid.core.database import GUIDDatabase, GUIDInfo
from com_guid.core.guid import GUID

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("com_guid_tools_registry_db", ROOT / "tools" / "registry_db.py")
tool = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = tool
_spec.loader.exec_module(tool)

SHELL = "{72C24DD5-D70A-438B-8A42-98424B88AFB8}"
PLUA = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"
LUA = "{6EDD6D74-C007-4E75-B76A-E5740995E24C}"
SCOPE = "{00000000-0000-0000-0000-00000000AA01}"
LIB = "{50A7E9B0-70EF-11D1-B75A-00A0C90564FE}"


class FakeRegistry:
    def __init__(self, keys):
        self.keys = keys  # path -> (default value or None, [subkeys])

    def subkeys(self, path):
        return list(self.keys.get(path, (None, []))[1])

    def default(self, path):
        return self.keys.get(path, (None, []))[0]


def registry():
    return FakeRegistry({
        "": (None, [".txt", "CLSID", "WScript.Shell", "Broken.ProgID", "{not a progid}", "bad progid!"]),
        "CLSID": (None, [SHELL, PLUA, LUA, "{00000000-0000-0000-0000-000000000000}", "not-a-guid", SCOPE]),
        f"CLSID\\{SHELL}": ("Windows Script Host Shell Object", []),
        f"CLSID\\{SHELL}\\ProgID": ("WScript.Shell.1", []),
        f"CLSID\\{SHELL}\\VersionIndependentProgID": ("WScript.Shell", []),
        f"CLSID\\{PLUA}": ("CMSTPLUA", []),
        f"CLSID\\{LUA}": ("PSFactoryBuffer", []),
        f"CLSID\\{SCOPE}": ("!!!", []),  # nothing usable left: skipped
        "Interface": (None, [LUA, SCOPE, "nope"]),
        f"Interface\\{LUA}": ("ICMLuaUtil", []),
        f"Interface\\{SCOPE}": ("IAzScope interface", []),
        "TypeLib": (None, [LIB, "x"]),
        f"TypeLib\\{LIB}": (None, ["1.0", "1.a", "junk"]),
        f"TypeLib\\{LIB}\\1.a": ("Microsoft Shell Controls And Automation", []),
        "WScript.Shell\\CLSID": (SHELL, []),
        "Broken.ProgID\\CLSID": ("garbage", []),
    })


def test_export_names_classes_interfaces_libraries_and_progids():
    db = tool.export(registry(), source="unit test")
    assert db.source == "unit test"
    assert db.lookup(SHELL) == GUIDInfo("WScript_Shell", "CLSID")
    assert db.lookup(PLUA) == GUIDInfo("CMSTPLUA", "CLSID")
    assert db.lookup_all(LUA) == (GUIDInfo("ICMLuaUtil", "IID"), GUIDInfo("PSFactoryBuffer", "CLSID"))
    assert db.lookup(SCOPE) == GUIDInfo("IAzScope", "IID")
    assert db.lookup(LIB) == GUIDInfo("Microsoft_Shell_Controls_And_Automation", "LIBID")  # newest version 1.a
    assert db.clsid_for_progid("WScript.Shell.1") == GUID.from_string(SHELL)
    assert db.clsid_for_progid("wscript.shell") == GUID.from_string(SHELL)
    assert db.clsid_for_progid("Broken.ProgID") is None and db.progid_count == 2
    assert len(db) == 5
    limited = tool.export(registry(), limit=1)
    assert len(limited) == 3  # one key per section: an interface, a class and a type library


@pytest.mark.parametrize("text, expected", [
    ("Windows Script Host Shell Object", "Windows_Script_Host_Shell_Object"), ("1st class", "_1st_class"),
    ("a--b..c", "a_b_c"), ("!!!", None), ("", None), (None, None), ("x" * 300, "x" * 128),
])
def test_identifier(text, expected):
    assert tool.identifier(text) == expected


def test_interface_name_and_versions():
    assert tool.interface_name("IShellWindows") == "IShellWindows"
    assert tool.interface_name("AVIFile Interface 1.22") == "AVIFile_Interface_1_22"
    assert tool.interface_name(None) is None
    assert tool._newest(["1.0", "2.0", "10.0", "junk"]) == "10.0" and tool._newest(["junk"]) is None


def test_main_writes_the_file(tmp_path, capsys):
    output = tmp_path / "registry.json.gz"
    assert tool.main([str(output), "--source", "test machine"], reader=registry()) == 0
    db = storage.load_database(output)
    assert db.source == "test machine" and len(db) == 5
    assert "total: 5 GUIDs" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform != "win32", reason="reads the Windows registry")
@pytest.mark.skipif(not os.environ.get("COM_GUID_REAL_REGISTRY"),
                    reason="opt-in: set COM_GUID_REAL_REGISTRY to read this machine's uncontrolled registry")
def test_real_registry_smoke(tmp_path):
    reader = tool.WinregReader()
    assert reader.subkeys("CLSID") and reader.default("CLSID\\{nonexistent}") is None
    assert reader.subkeys("NoSuchKey\\Anywhere") == []
    db = tool.export(reader, limit=50)
    assert len(db) > 0


def test_main_refuses_other_platforms(monkeypatch, tmp_path):
    monkeypatch.setattr(tool.sys, "platform", "linux")
    with pytest.raises(SystemExit):
        tool.main([str(tmp_path / "x.json")])
