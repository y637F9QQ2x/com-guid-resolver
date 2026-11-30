"""plugin.py: settings, databases, the background task and the command functions."""

import json

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import plugin
from com_guid.core.database import GUIDDatabase, GUIDInfo
from com_guid.core.errors import ParseError


@pytest.fixture
def registered():
    plugin._register_settings()
    yield


def set_value(name, value):
    settings = bn.Settings()
    key = f"{plugin.SETTINGS_GROUP}.{name}"
    kind = bn.Settings._schema[key]["type"]
    setter = {"boolean": settings.set_bool, "number": settings.set_integer, "string": settings.set_string,
              "array": settings.set_string_list}[kind]
    if kind == "string":
        value = str(value)
    setter(key, value)


# --------------------------------------------------------------------------- settings


def test_defaults_without_registration():
    options = plugin.Options.from_settings()
    assert options.run == plugin.adapter.RunOptions() and options.show_report and options.database_paths == ()


def test_defaults_after_registration(registered):
    options = plugin.Options.from_settings()
    assert options.run.alignment == 4 and options.run.name_guids and not options.run.comment_guids
    assert options.run.fallback_iunknown and not options.run.report_candidates


def test_settings_overrides(registered):
    set_value("alignment", 16)
    set_value("commentGuids", True)
    set_value("renameVariables", False)
    set_value("showReport", False)
    set_value("databasePaths", ["a.json", "  ", "b.json.gz"])
    options = plugin.Options.from_settings()
    assert options.run.alignment == 16 and options.run.comment_guids and not options.run.rename_variables
    assert not options.show_report and options.database_paths == ("a.json", "b.json.gz")


def test_invalid_alignment_falls_back_to_4(registered):
    set_value("alignment", 3)
    options = plugin.Options.from_settings()
    assert options.run.alignment == 4
    assert options.notes == ("GUID alignment '3' is not one of 1, 2, 4, 8, 16; 4 is used",)
    assert any("alignment '3'" in text for _l, text, _n in bn.LOG)
    report = plugin.ResolveTask(cs.build_view(), "t", options=options)
    report.start()
    assert "GUID alignment '3' is not one of 1, 2, 4, 8, 16; 4 is used" in bn.REPORTS[-1][2]  # also in the report


def test_alignment_is_an_enum_setting():
    props = dict(plugin.SETTINGS)["alignment"]
    assert props["type"] == "string" and props["enum"] == ["1", "2", "4", "8", "16"]
    assert len(props["enumDescriptions"]) == 5 and props["default"] == "4"


def test_settings_api_errors_fall_back_to_defaults(registered, monkeypatch):
    def broken(self, key, resource=None):
        raise RuntimeError("settings unavailable")

    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    monkeypatch.setattr(bn.Settings, "get_string", lambda self, key, resource=None: "x")
    options = plugin.Options.from_settings()
    assert options.run == plugin.adapter.RunOptions() and options.notes


def test_registration_failures_are_logged(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, props: False)
    plugin._register_settings()
    assert sum("could not be registered" in text for _l, text, _n in bn.LOG) == len(plugin.SETTINGS)


def test_every_setting_has_a_complete_schema():
    for name, props in plugin.SETTINGS:
        assert props["title"] and props["description"] and props["type"] in ("boolean", "string", "array")
        json.dumps(props)
        assert name in plugin._DEFAULTS


# --------------------------------------------------------------------------- databases


def test_current_database_merges_extra_files(tmp_path):
    good = tmp_path / "extra.json.gz"
    GUIDDatabase([(cs.IID_IWBEMLOCATOR, GUIDInfo("MyLocator", "IID"))], source="mine").save(good)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    options = plugin.Options(plugin.adapter.RunOptions(), True, (str(good), str(bad), str(tmp_path / "missing.json")))
    database, loaded, skipped = plugin.current_database(options)
    assert loaded == [str(good)]
    assert [path for path, _reason in skipped] == [str(bad), str(tmp_path / "missing.json")]
    assert "not valid JSON" in skipped[0][1] and skipped[1][1]
    assert database.lookup(cs.IID_IWBEMLOCATOR) == GUIDInfo("MyLocator", "IID")
    assert database.lookup(cs.CLSID_WBEMLOCATOR) == GUIDInfo("WbemLocator", "CLSID")
    warnings = [text for level, text, _n in bn.LOG if level == "warn"]
    assert any("bad.json" in w for w in warnings) and any("missing.json" in w for w in warnings)


def test_broken_bundled_database_keeps_the_plugin_usable(monkeypatch):
    def broken():
        raise ParseError("corrupt")

    monkeypatch.setattr(plugin, "load_bundled", broken)
    database, loaded, skipped = plugin.current_database(None)
    assert len(database) == 0 and loaded == [] and skipped == [] and "unavailable" in database.source
    assert any(level == "error" and "corrupt" in text for level, text, _n in bn.LOG)


# --------------------------------------------------------------------------- background task


def test_resolve_task_runs_and_reports():
    bv = cs.build_view()
    task = plugin.resolve_view(bv)
    assert task.started and task.finished and task.result is not None
    view, title, markdown, plaintext = bn.REPORTS[-1]
    assert view is bv and title == "COM GUID Resolver: client.exe"
    assert "CLSID_WbemLocator" in markdown and "Scope: whole view; GUID alignment 4" in markdown
    assert plaintext.startswith("COM GUID Resolver: client.exe")
    assert any(text.startswith("COM GUID Resolver: scanning") for text in task.progress_history)
    assert any(level == "info" and "COM calls" in text for level, text, _n in bn.LOG)


@pytest.mark.parametrize("filename, expected", [
    ("samples\\client.exe", "client.exe"),
    ("C:\\Users\\me\\samples\\client.exe", "client.exe"),
    ("/home/me/samples/client.exe", "client.exe"),
    ("samples/mixed\\client.exe", "client.exe"),
    ("client.exe", "client.exe"),
    ("samples\\", "samples"),
    ("", "view"),
    (None, "view"),
])
def test_view_title_strips_any_directory_separator_on_every_os(filename, expected):
    class _File:
        pass

    class _View:
        file = _File()

    _View.file.filename = filename
    assert plugin._view_title(_View()) == expected


def test_resolve_function_task():
    bv = cs.build_view()
    tasks = bv.get_function_at(cs.TEXT + 0x100)
    task = plugin.resolve_function(bv, tasks)
    assert task.result.matches == [] and len(task.result.calls) == 2
    assert "Scope: functions: tasks" in bn.REPORTS[-1][2]


def test_report_can_be_switched_off(registered):
    set_value("showReport", False)
    plugin.resolve_view(cs.build_view())
    assert bn.REPORTS == []


def test_extra_database_is_named_in_the_report(registered, tmp_path):
    extra = tmp_path / "extra.json"
    GUIDDatabase([(cs.UNKNOWN_CLSID, GUIDInfo("SampleImplant", "CLSID"))]).save(extra)
    set_value("databasePaths", [str(extra)])
    bv = cs.build_view()
    plugin.resolve_view(bv)
    assert bv.user_symbols[cs.guid_address(cs.UNKNOWN_CLSID)].name == "CLSID_SampleImplant"
    assert f"Extra database: {extra}" in bn.REPORTS[-1][3]  # plain-text report


def test_cancelled_task_changes_nothing():
    bv = cs.build_view()
    task = plugin.ResolveTask(bv, "t")
    task.cancelled = True
    task.start()
    assert task.result.cancelled and bv.mutations == [] and bn.REPORTS == []
    assert any("cancelled" in text for _l, text, _n in bn.LOG)


def test_task_failures_are_logged(monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(plugin.adapter, "run", explode)
    task = plugin.ResolveTask(cs.build_view(), "t")
    task.start()
    assert task.finished and task.result is None
    assert any(level == "error" and "boom" in text for level, text, _n in bn.LOG)


# --------------------------------------------------------------------------- commands


def test_define_guid_command():
    bv = cs.build_view()
    message = plugin.define_guid_command(bv, cs.guid_address(cs.IID_ITASKSERVICE))
    assert message.endswith("is IID_ITaskService; symbol IID_ITaskService written; typed as IID")
    bv.write_bytes(cs.RDATA + 0x200, cs.UNKNOWN_IID.to_bytes())
    assert "is not in the GUID database; symbol GUID_" in plugin.define_guid_command(bv, cs.RDATA + 0x200)
    assert plugin.define_guid_command(bv, cs.BASE + cs.SIZE - 1) is None
    assert bn.MESSAGES == []  # headless: the log only
    bn.STATE["ui"] = True
    plugin.define_guid_command(bv, cs.guid_address(cs.IID_ITASKSERVICE))
    assert bn.MESSAGES[-1][1].endswith("typed as IID")  # the UI shows the outcome


def test_define_interfaces_command():
    bv = cs.build_view()
    text = plugin.define_interfaces_command(bv)
    assert text.startswith("defined: IBackgroundCopyJob, IBackgroundCopyManager, IClassFactory") and text.endswith("already present: none")
    assert plugin.define_interfaces_command(bv).startswith("defined: none; already present: IBackgroundCopyJob")


def test_search_command():
    bv = cs.build_view()
    bn.queue_response("get_text_line_input", "IWbemLocator")
    text = plugin.search_command(bv)
    assert "| {DC12A687-737F-11CF-884D-00AA004B2E24} | IID_IWbemLocator | IID |" in text
    assert bn.REPORTS[-1][1] == "COM GUID Resolver: search"
    bn.queue_response("get_text_line_input", "{4590F811-1D3A-11D0-891F-00AA004B2E24}")
    assert "CLSID_WbemLocator" in plugin.search_command(bv)
    assert plugin.search_command(bv) is None  # dialog cancelled


def test_database_command():
    text = plugin.database_command(cs.build_view())
    assert "- GUIDs: 15441" in text and "win32metadata 63.0.31" in text and "curated supplement" in text
    assert "- Interfaces with vtables: 7845" in text and "- APIs with argument roles: 1112" in text
    assert "- Property keys: 2308" in text and "- ProgIDs: 50" in text and "could not be loaded" not in text


def test_safe_wrappers():
    def action(bv):
        raise ValueError("bad input")

    wrapped = plugin._safe(action)
    assert wrapped(None) is None
    assert any(level == "error" and "action failed: bad input" in text for level, text, _n in bn.LOG)
    assert bn.MESSAGES == []
    bn.STATE["ui"] = True
    wrapped(None)
    assert bn.MESSAGES[-1][:2] == (plugin.MENU, "bad input")

    def check(bv):
        raise RuntimeError("no")

    assert plugin._safe_check(check)(None) is False
    assert plugin._safe_check(lambda bv: 1)(None) is True


def test_validity_checks():
    bv = cs.build_view()
    assert plugin._has_address(bv, 5) and not plugin._has_address(bv, True) and not plugin._has_address(None, 5)
    assert plugin._has_view(bv) and not plugin._has_view(None)
    assert plugin._has_function(bv, object()) and not plugin._has_function(bv, None)
    assert plugin._can_read_guid(bv, cs.RDATA) and not plugin._can_read_guid(bv, cs.BASE + cs.SIZE - 2)
    assert not plugin._can_read_guid(None, 0) and not plugin._can_read_guid(bv, None)


def test_command_table_matches_registration():
    plugin_commands = {name for _m, name, _d, _a, _c in plugin.COMMANDS}
    assert len(plugin_commands) == len(plugin.COMMANDS)
    assert all(callable(action) and callable(check) for _m, _n, _d, action, check in plugin.COMMANDS)
