"""plugin.py: settings, databases, the background task and the command functions."""

import json
import os

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import plugin, storage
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
    storage.save_database(GUIDDatabase([(cs.IID_IWBEMLOCATOR, GUIDInfo("MyLocator", "IID"))], source="mine"), good)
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
    ("D:\\work\\samples\\client.exe", "client.exe"),
    ("/srv/samples/client.exe", "client.exe"),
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
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_CLSID, GUIDInfo("SampleImplant", "CLSID"))]), extra)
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
    message = plugin.define_guid_command(bv, cs.guid_address(cs.IID_ITASKSERVICE)).text
    assert message.endswith("is IID_ITaskService; symbol IID_ITaskService written; typed as IID")
    bv.write_bytes(cs.RDATA + 0x200, cs.UNKNOWN_IID.to_bytes())
    assert "is not in the GUID database; symbol GUID_" in plugin.define_guid_command(bv, cs.RDATA + 0x200).text
    assert plugin.define_guid_command(bv, cs.BASE + cs.SIZE - 1).text is None
    assert bn.MESSAGES == []  # headless: the log only
    bn.STATE["ui"] = True
    plugin.define_guid_command(bv, cs.guid_address(cs.IID_ITASKSERVICE))
    assert bn.MESSAGES[-1][1].endswith("typed as IID</p>")  # the UI shows the outcome


def test_define_interfaces_command():
    bv = cs.build_view()
    task = plugin.define_interfaces_command(bv)
    assert isinstance(task, bn.BackgroundTaskThread) and task.can_cancel and task.finished
    text = task.text
    assert text.startswith("defined: IBackgroundCopyJob, IBackgroundCopyManager, IClassFactory") and text.endswith("already present: none")
    assert plugin.define_interfaces_command(bv).text.startswith("defined: none; already present: IBackgroundCopyJob")


def test_search_command():
    bv = cs.build_view()
    bn.queue_response("get_text_line_input", "IWbemLocator")
    text = plugin.search_command(bv).text
    assert "| {DC12A687-737F-11CF-884D-00AA004B2E24} | IID_IWbemLocator | IID |" in text
    assert bn.REPORTS[-1][1] == "COM GUID Resolver: search" and bn.REPORTS[-1][2] == text
    bn.queue_response("get_text_line_input", "{4590F811-1D3A-11D0-891F-00AA004B2E24}")
    assert "CLSID_WbemLocator" in plugin.search_command(bv).text
    assert plugin.search_command(bv) is None  # dialog cancelled


def test_search_command_runs_a_cancellable_background_task():
    bv = cs.build_view()
    bn.queue_response("get_text_line_input", "WbemLocator")
    task = plugin.search_command(bv)
    assert isinstance(task, plugin.SearchTask) and isinstance(task, bn.BackgroundTaskThread)
    assert task.started and task.finished and task.can_cancel
    assert any(text.startswith("COM GUID Resolver: searching 0x") for text in task.progress_history)
    assert bn.PROMPTS[0][0] == "get_text_line_input"  # asked before the task started


def test_cancelled_search_shows_no_report():
    task = plugin.SearchTask(cs.build_view(), "WbemLocator")
    task.cancelled = True
    task.start()
    assert task.text is None and bn.REPORTS == []
    assert any(level == "warn" and "search cancelled" in text for level, text, _n in bn.LOG)


def test_search_failures_are_logged(monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(plugin.adapter, "find_guid_occurrences", explode)
    bn.STATE["ui"] = True
    task = plugin.SearchTask(cs.build_view(), "WbemLocator")
    task.start()
    assert task.finished and task.text is None
    assert any(level == "error" and "boom" in text for level, text, _n in bn.LOG)
    assert bn.MESSAGES[-1][1].startswith("<p>COM GUID Resolver: search failed: boom")


def test_database_command():
    task = plugin.database_command(cs.build_view())
    assert task.can_cancel and task.finished
    text = task.text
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
    assert bn.MESSAGES[-1][:2] == (plugin.MENU, "<p>bad input</p>")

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


# --------------------------------------------------------------------------- extra databases are parsed once


def test_an_unchanged_extra_database_is_parsed_once(tmp_path, monkeypatch):
    path = tmp_path / "extra.json"
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_CLSID, GUIDInfo("SampleImplant", "CLSID"))]), path)
    plugin._forget_extra_database(str(path))
    loads = []
    original = storage.load_database

    def counting(source, **kwargs):
        if os.fspath(source) == str(path):
            loads.append(source)
        return original(source, **kwargs)

    monkeypatch.setattr(storage, "load_database", counting)
    options = plugin.Options(plugin.adapter.RunOptions(), True, (str(path),))
    first = plugin.current_database(options)
    second = plugin.current_database(options)
    assert loads == [str(path)]  # the second call reused the parsed file
    assert first.loaded == second.loaded == [str(path)]
    assert second.database.lookup(cs.UNKNOWN_CLSID) == GUIDInfo("SampleImplant", "CLSID")
    status = os.stat(path)
    os.utime(path, ns=(status.st_atime_ns, status.st_mtime_ns + 2_000_000_000))  # touched: parsed again
    plugin.current_database(options)
    assert len(loads) == 2
    plugin.current_database(options)
    assert len(loads) == 2
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_CLSID, GUIDInfo("OtherName", "CLSID"))]), path)
    os.utime(path, ns=(status.st_atime_ns, status.st_mtime_ns + 2_000_000_000))  # same time, another size
    assert plugin.current_database(options).database.lookup(cs.UNKNOWN_CLSID) == GUIDInfo("OtherName", "CLSID")
    assert len(loads) == 3
    path.unlink()
    selection = plugin.current_database(options)  # a file that is gone is skipped as before
    assert selection.loaded == [] and [p for p, _reason in selection.skipped] == [str(path)]


def test_name_guid_here_refreshes_the_cached_database(registered, tmp_path):
    path = tmp_path / "mine.json"
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_IID, GUIDInfo("Old", "IID"))], source="mine"), path)
    bn.Settings().set_string_list(f"{plugin.SETTINGS_GROUP}.databasePaths", [str(path)])
    options = plugin.Options.from_settings()
    assert plugin.current_database(options).database.lookup(cs.UNKNOWN_CLSID) is None  # now cached
    bn.queue_response("get_choice_input", 1)
    bn.queue_response("get_text_line_input", "SampleImplant")
    plugin.name_guid_command(cs.build_view(), cs.guid_address(cs.UNKNOWN_CLSID))
    assert plugin.current_database(options).database.lookup(cs.UNKNOWN_CLSID) == GUIDInfo("SampleImplant", "CLSID")


# --------------------------------------------------------------------------- one writer per view


def test_a_second_writer_on_the_same_view_is_refused():
    bv = cs.build_view()
    inner = []

    class Outer(plugin.ResolveTask):
        def _run(self):
            assert plugin._claim(self.bv)  # as resolve_view does before it starts the task
            inner.append(plugin.resolve_view(self.bv))
            inner.append(plugin.preview_view(self.bv))
            inner.append(plugin.resolve_function(self.bv, self.bv.functions[0]))
            inner.append(plugin.define_guid_command(self.bv, cs.guid_address(cs.IID_ITASKSERVICE)))
            inner.append(plugin.name_guid_command(self.bv, cs.guid_address(cs.UNKNOWN_IID)))
            inner.append(plugin.remove_command(self.bv))
            assert plugin.resolve_view(cs.build_view()) is not None  # another view is not blocked
            raise RuntimeError("boom")

    bn.STATE["ui"] = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)  # the removal's question
    Outer(bv, "outer").start()
    assert inner == [None] * 6
    assert bv.user_symbols == {} and [p[0] for p in bn.PROMPTS] == ["show_message_box"]  # no other dialog
    busy = [m for m in bn.MESSAGES if m[1] == f"<p>{plugin.BUSY_TEXT}</p>"]
    assert len(busy) == 6 and all(m[3] == bn.MessageBoxIcon.WarningIcon for m in busy)
    assert any(level == "error" and "boom" in text for level, text, _n in bn.LOG)
    bn.STATE["ui"] = False
    task = plugin.resolve_view(bv)  # released although the outer task failed
    assert task is not None and task.result is not None and bv.user_symbols
    assert plugin.define_guid_command(bv, cs.guid_address(cs.IID_ITASKSERVICE)) is not None


def test_a_failing_start_releases_the_view(monkeypatch):
    bv = cs.build_view()

    def broken_start(self):
        raise RuntimeError("no thread")

    monkeypatch.setattr(plugin.ResolveTask, "start", broken_start)
    with pytest.raises(RuntimeError):
        plugin.resolve_view(bv)
    monkeypatch.undo()
    assert plugin.resolve_view(bv) is not None


def test_views_are_told_apart_by_their_session():
    first, second = cs.build_view(), cs.build_view()
    assert plugin._view_key(first) != plugin._view_key(second)
    assert plugin._view_key(first) == plugin._view_key(first)

    class Bare:
        pass

    bare = Bare()
    assert plugin._view_key(bare) == ("object", id(bare))
    assert plugin._claim(bare) and not plugin._claim(bare)
    plugin._release(bare)
    assert plugin._claim(bare)
    plugin._release(bare)


# --------------------------------------------------------------------------- message boxes


def test_message_boxes_show_names_from_the_binary_literally():
    bn.STATE["ui"] = True
    plugin._notify("CComPtr<IUnknown>::CoCreateInstance & [x](https://x.example)\nnext line", warning=True)
    title, text, buttons, icon = bn.MESSAGES[-1]
    assert text == "<p>CComPtr&lt;IUnknown&gt;::CoCreateInstance &amp; [x](https://x.example)<br>next line</p>"
    assert (title, buttons, icon) == (plugin.MENU, bn.MessageBoxButtonSet.OKButtonSet, bn.MessageBoxIcon.WarningIcon)
    assert bn.LOG[-1][1] == "CComPtr<IUnknown>::CoCreateInstance & [x](https://x.example)\nnext line"  # log as is
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    assert plugin.adapter.ask_yes_no(plugin.MENU, "Remove <all>?")
    assert bn.MESSAGES[-1][1] == "<p>Remove &lt;all&gt;?</p>"


def test_a_path_the_os_rejects_is_skipped_not_fatal(registered, tmp_path):
    good = tmp_path / "extra.json"
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_CLSID, GUIDInfo("SampleImplant", "CLSID"))]), good)
    options = plugin.Options(plugin.adapter.RunOptions(), True, ("C:/db\u0000.json", str(good)))
    selection = plugin.current_database(options)  # os.stat raised ValueError (embedded null character) before
    assert selection.loaded == [str(good)] and [path for path, _r in selection.skipped] == ["C:/db\u0000.json"]
    assert selection.database.lookup(cs.UNKNOWN_CLSID) == GUIDInfo("SampleImplant", "CLSID")
    assert not selection.complete


def test_an_unreadable_extra_database_keeps_the_names_it_gave(registered, tmp_path):
    extra = tmp_path / "extra.json"
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_CLSID, GUIDInfo("SampleImplant", "CLSID"))]), extra)
    set_value("databasePaths", [str(extra)])
    bv = cs.build_view()
    plugin.resolve_view(bv)
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    assert bv.user_symbols[address].name == "CLSID_SampleImplant"
    extra.write_text("{corrupt", encoding="utf-8")
    task = plugin.resolve_view(bv)
    assert bv.user_symbols[address].name == "CLSID_SampleImplant"  # was renamed to a digit name
    assert any("incomplete" in note for note in task.result.notes)


def test_an_unavailable_bundled_database_retires_no_names(registered, monkeypatch):
    bv = cs.build_view()
    plugin.resolve_view(bv)
    before = {address: symbol.name for address, symbol in bv.user_symbols.items()}
    assert before[cs.guid_address(cs.IID_IUNKNOWN)] == "IID_IUnknown"

    def broken():
        raise ParseError("corrupt")

    monkeypatch.setattr(plugin, "load_bundled", broken)
    task = plugin.resolve_view(bv)
    after = {address: symbol.name for address, symbol in bv.user_symbols.items()}
    assert after == before and task.result.summary.stale_removed == 0
