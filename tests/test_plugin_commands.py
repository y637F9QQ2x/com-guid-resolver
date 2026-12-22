"""plugin.py commands: preview, identify, define/name GUIDs, interface types, search, removal and feedback."""

import json

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid import plugin, storage
from com_guid.core import database as core_database
from com_guid.core.database import GUIDDatabase, GUIDInfo


@pytest.fixture
def registered():
    plugin._register_settings()
    yield


def set_paths(paths):
    bn.Settings().set_string_list(f"{plugin.SETTINGS_GROUP}.databasePaths", list(paths))


def yes():
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)


# --------------------------------------------------------------------------- runs


def test_preview_changes_nothing_and_says_so():
    bv = cs.build_view()
    task = plugin.preview_view(bv)
    assert task.result.preview and bv.mutations == []
    _view, title, markdown, plaintext = bn.REPORTS[-1]
    assert title == "COM GUID Resolver: preview of client.exe"
    assert "**Preview: nothing was changed.**" in markdown and "would be typed IID and named" in markdown
    assert "Preview: nothing was changed." in plaintext
    assert any("preview, nothing changed" in text for _l, text, _n in bn.LOG)


def test_function_command_always_resolves_calls(registered):
    bn.Settings().set_bool(f"{plugin.SETTINGS_GROUP}.resolveCalls", False)
    bv = cs.build_view()
    task = plugin.resolve_function(bv, bv.get_function_at(cs.TEXT + 0x100))
    assert len(task.result.calls) == 2
    whole = plugin.resolve_view(cs.build_view())
    assert whole.result.calls == []
    markdown = bn.REPORTS[-1][2]
    assert "COM call analysis is disabled (setting com_guid.resolveCalls)" in markdown


def test_report_context_names_apis_counts_and_skipped_databases(registered, tmp_path):
    missing = tmp_path / "missing.json"
    set_paths([str(missing)])
    plugin.resolve_view(cs.build_view())
    markdown = bn.REPORTS[-1][2]
    assert f"Extra database skipped: {missing}" in markdown.replace("\\\\", "\\")
    assert "Supported APIs in this view: CoCreateInstance, CoGetClassObject, LoadRegTypeLib" in markdown
    assert "Functions analysed: 3; call sites examined: 6" in markdown
    assert "[0x" in markdown and "binaryninja://?expr=" in markdown  # clickable addresses


def test_nothing_found_explains_why():
    bv = bn.BinaryView(b"\x00" * 64)
    plugin.resolve_view(bv)
    markdown = bn.REPORTS[-1][2]
    assert "No supported COM API is imported or named in this view" in markdown
    assert "No changes were made." in markdown


def test_task_errors_reach_the_ui(monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(plugin.adapter, "run", explode)
    bn.STATE["ui"] = True
    plugin.ResolveTask(cs.build_view(), "t").start()
    assert bn.MESSAGES[-1][1].startswith("<p>t failed: boom") and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon


def test_cancelled_task_tells_the_ui():
    bn.STATE["ui"] = True
    task = plugin.ResolveTask(cs.build_view(), "t")
    task.cancelled = True
    task.start()
    assert bn.MESSAGES[-1][1] == "<p>t: cancelled; nothing was changed</p>"


# --------------------------------------------------------------------------- per-address commands


def test_identify_command_changes_nothing():
    bv = cs.build_view()
    text = plugin.identify_command(bv, cs.guid_address(cs.IID_IMEDIACONTROL)).text
    assert text.endswith("IID_IMediaControl, LIBID_QuartzNetTypeLib") and bv.mutations == []
    bn.STATE["ui"] = True
    plugin.identify_command(bv, cs.guid_address(cs.CLSID_WBEMLOCATOR))
    assert bn.MESSAGES[-1][1].endswith("CLSID_WbemLocator</p>")


def test_define_guid_refuses_code_without_confirmation():
    bv = cs.build_view()
    address = cs.TEXT + 0x20
    bv.write_bytes(address, cs.IID_IUNKNOWN.to_bytes())
    assert plugin.define_guid_command(bv, address) is None
    assert address not in bv.data_vars
    assert any("lies inside the function main" in text and "Nothing was changed" in text
               for _l, text, _n in bn.LOG)
    bn.STATE["ui"] = True
    assert plugin.define_guid_command(bv, address) is None  # the question was answered No
    assert bn.MESSAGES[-2][2] == bn.MessageBoxButtonSet.YesNoButtonSet
    yes()
    assert plugin.define_guid_command(bv, address).text.endswith("typed as IID")
    assert bv.data_vars[address].type.text == "IID"


def test_name_guid_command_saves_to_the_first_database(registered, tmp_path):
    path = tmp_path / "mine.json"
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_IID, GUIDInfo("Old", "IID"))], source="mine"), path)
    set_paths([str(path), str(tmp_path / "other.json")])
    bv = cs.build_view()
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    bn.queue_response("get_choice_input", 1)  # CLSID
    bn.queue_response("get_text_line_input", "CLSID_SampleImplant")
    text = plugin.name_guid_command(bv, address).text
    assert text.startswith(f"Saved {cs.UNKNOWN_CLSID} as CLSID_SampleImplant in {path}.")
    saved = storage.load_database(path)
    assert saved.lookup(cs.UNKNOWN_CLSID) == GUIDInfo("SampleImplant", "CLSID") and saved.source == "mine"
    assert saved.lookup(cs.UNKNOWN_IID) == GUIDInfo("Old", "IID")
    assert bv.get_symbol_at(address).name == "CLSID_SampleImplant"  # applied right away


def test_name_guid_command_creates_a_database_file(registered, tmp_path):
    path = tmp_path / "new.json"
    bv = cs.build_view()
    bn.queue_response("get_choice_input", 3)  # other GUID
    bn.queue_response("get_text_line_input", "SID_MyService")
    bn.queue_response("get_save_filename_input", str(path))
    plugin.name_guid_command(bv, cs.guid_address(cs.UNKNOWN_IID))
    assert storage.load_database(path).lookup(cs.UNKNOWN_IID) == GUIDInfo("SID_MyService", "GUID")
    assert bn.Settings().get_string_list(f"{plugin.SETTINGS_GROUP}.databasePaths") == [str(path)]
    assert bv.get_symbol_at(cs.guid_address(cs.UNKNOWN_IID)).name == "SID_MyService"


def test_name_guid_command_cancel_and_errors(registered, tmp_path):
    bv = cs.build_view()
    address = cs.guid_address(cs.UNKNOWN_IID)
    assert plugin.name_guid_command(bv, address) is None  # kind dialog cancelled
    bn.queue_response("get_choice_input", 0)
    assert plugin.name_guid_command(bv, address) is None  # name dialog cancelled
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "not a name")
    assert plugin.name_guid_command(bv, address) is None  # an invalid name: refused before any work starts
    assert bn.LOG[-1][0] == "error" and bn.LOG[-1][1].startswith("Not saved: ")
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "IMine")
    assert plugin.name_guid_command(bv, address) is None  # no file chosen
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    set_paths([str(broken)])
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "IID_IMine")
    assert "is not a GUID database the plugin can extend" in plugin.name_guid_command(bv, address).text
    assert broken.read_text(encoding="utf-8") == "{not json"  # left unchanged
    directory = tmp_path / "a directory"
    directory.mkdir()
    set_paths([str(directory / "sub" / "x.json")])
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "IMine")
    assert "could not be written" in plugin.name_guid_command(bv, address).text
    assert not (directory / "sub").exists() and list(directory.iterdir()) == []  # nothing was created
    assert plugin.name_guid_command(bv, cs.BASE + cs.SIZE - 4) is None  # nothing to read


def test_name_guid_in_code_saves_but_does_not_define(registered, tmp_path):
    path = tmp_path / "mine.json"
    set_paths([str(path)])
    bv = cs.build_view()
    address = cs.TEXT + 0x40
    bv.write_bytes(address, cs.UNKNOWN_IID.to_bytes())
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "IInCode")
    text = plugin.name_guid_command(bv, address).text
    # Saved, not defined, and the message says why (Define GUID Here asks first in the same situation).
    assert text.startswith(f"Saved {cs.UNKNOWN_IID} as IID_IInCode in {path}. The GUID was not defined at "
                           f"0x{address:x}: 0x{address:x} lies inside the function main.")
    assert "breaks the disassembly" in text and text.endswith("Define GUID Here can still do it.")
    assert address not in bv.data_vars and address not in bv.user_symbols
    assert storage.load_database(path).lookup(cs.UNKNOWN_IID).symbol == "IID_IInCode"


@pytest.mark.parametrize("answer", [bn.MessageBoxButtonResult.YesButton, bn.MessageBoxButtonResult.NoButton])
def test_name_guid_in_code_asks_in_the_ui(registered, tmp_path, answer):
    path = tmp_path / "mine.json"
    set_paths([str(path)])
    bv = cs.build_view()
    address = cs.TEXT + 0x40
    bv.write_bytes(address, cs.UNKNOWN_IID.to_bytes())
    bn.STATE["ui"] = True
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "IInCode")
    bn.queue_response("show_message_box", answer)
    text = plugin.name_guid_command(bv, address).text
    question = next(m for m in bn.MESSAGES if m[2] == bn.MessageBoxButtonSet.YesNoButtonSet)
    assert "lies inside the function main" in question[1] and question[1].endswith("Define the GUID there anyway?</p>")
    if answer == bn.MessageBoxButtonResult.YesButton:
        assert bv.user_symbols[address].name == "IID_IInCode" and address in bv.data_vars
        assert "symbol IID_IInCode written" in text
    else:
        assert address not in bv.user_symbols and "The GUID was not defined" in text


# --------------------------------------------------------------------------- interface types


@pytest.mark.parametrize("query", ["IShellLinkW", "iid_ishelllinkw", "{000214F9-0000-0000-C000-000000000046}"])
def test_define_interface_command(query):
    bv = cs.build_view()
    bn.queue_response("get_text_line_input", query)
    task = plugin.define_interface_command(bv)
    assert task.can_cancel and task.finished
    assert task.text == "Defined IShellLinkW with its 21 methods." and "IShellLinkW" in bv.user_types
    bn.queue_response("get_text_line_input", "IShellLinkW")
    assert plugin.define_interface_command(bv).text == "IShellLinkW already exists in this view; nothing was changed."


def test_define_interface_command_suggestions_and_failures(monkeypatch):
    bv = cs.build_view()
    assert plugin.define_interface_command(bv) is None
    bn.queue_response("get_text_line_input", "ShellLink")
    text = plugin.define_interface_command(bv).text
    assert text.startswith("No interface named ShellLink is bundled. Similar names: IShellLinkA, IShellLinkW")
    bn.queue_response("get_text_line_input", "{11112222-3333-4444-8555-666677778888}")
    assert plugin.define_interface_command(bv).text.startswith("No interface named")

    def reject(text, *args, **kwargs):
        raise SyntaxError("rejected")

    monkeypatch.setattr(bv, "parse_types_from_string", reject)
    bn.queue_response("get_text_line_input", "IStream")
    assert plugin.define_interface_command(bv).text == "IStream could not be defined: IStream (rejected)"


def test_define_interfaces_command_reports_failures(monkeypatch):
    bv = cs.build_view()

    def reject(text, *args, **kwargs):
        raise SyntaxError("rejected")

    monkeypatch.setattr(bv, "parse_types_from_string", reject)
    bn.STATE["ui"] = True
    text = plugin.define_interfaces_command(bv).text
    assert "failed: IBackgroundCopyJob (rejected)" in text
    assert bn.MESSAGES[-1][3] == bn.MessageBoxIcon.WarningIcon


# --------------------------------------------------------------------------- search, summary, removal


def test_search_lists_where_the_guids_occur():
    bv = cs.build_view()
    bn.queue_response("get_text_line_input", "WbemLocator")
    text = plugin.search_command(bv).text
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    assert f"| CLSID_WbemLocator | CLSID | [0x{address:x}](binaryninja://?expr=0x{address:x}) |" in text
    bn.queue_response("get_text_line_input", "PKEY_Title")
    assert "## Property keys" in plugin.search_command(bv).text
    bn.queue_response("get_text_line_input", "IID_ID3D")
    assert "First 100 of " in plugin.search_command(bv).text  # the limit is visible


def test_database_summary_lists_skipped_files_and_catalog_errors(registered, tmp_path, monkeypatch):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"format": "other"}), encoding="utf-8")
    set_paths([str(bad)])
    monkeypatch.setattr(type(plugin.KNOWN_VTABLES), "error", property(lambda self: "broken file"))
    text = plugin.database_command(cs.build_view()).text
    assert "Extra file skipped:" in text and "not a GUID database" in text
    assert "The bundled interface database could not be loaded: broken file" in text


def test_remove_command(registered):
    bv = cs.build_view()
    plugin.resolve_view(bv)
    assert bv.user_symbols
    bn.STATE["ui"] = True
    assert plugin.remove_command(bv) is None and bv.user_symbols  # the confirmation was answered No
    yes()
    task = plugin.remove_command(bv)
    assert task.can_cancel and task.finished
    text = task.text
    assert text.startswith("COM GUID Resolver annotations: removed ") and bv.user_symbols == {}
    bn.STATE["ui"] = False
    assert "removed 0 symbol(s)" in plugin.remove_command(bv).text  # headless: no question, nothing left


def test_search_for_an_unknown_guid_shows_where_it_occurs():
    bv = cs.build_view()
    bn.queue_response("get_text_line_input", str(cs.UNKNOWN_CLSID))
    text = plugin.search_command(bv).text
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    assert f"{cs.UNKNOWN_CLSID} is a valid GUID, but it is not in the database." in text
    assert f"In this view: [0x{address:x}](binaryninja://?expr=0x{address:x})." in text
    absent = "{11112222-3333-4444-8555-666677778888}"
    bn.queue_response("get_text_line_input", absent)
    assert "Its 16-byte form does not occur in this view." in plugin.search_command(bv).text
    bn.queue_response("get_text_line_input", "{00000000-0000-0000-0000-000000000000}")
    assert "The all-zero GUID (GUID_NULL) is not searched for in the view." in plugin.search_command(bv).text
    assert bv.mutations == []


def test_report_says_call_analysis_is_off(registered):
    bn.Settings().set_bool("com_guid.resolveCalls", False)
    bv = cs.build_view()
    plugin.resolve_view(bv)
    _view, _title, markdown, plaintext = bn.REPORTS[-1]
    reason = "COM call analysis is disabled (setting com_guid.resolveCalls), so no calls were analysed."
    assert reason in markdown and reason in plaintext
    assert "No supported COM API is imported" not in markdown


# --------------------------------------------------------------------------- cancelling a removal, database limits


def _state_of(bv):
    return (dict(bv.user_symbols), dict(bv.data_vars), dict(bv.comments), json.dumps(bv.metadata, sort_keys=True),
            [(dict(f.user_vars), dict(f.comments), list(f.tags)) for f in bv.functions], dict(bv.tag_types))


def test_a_removal_cancelled_midway_changes_nothing(monkeypatch):
    bv = cs.build_view()
    plugin.resolve_view(bv)
    before = _state_of(bv)
    assert bv.user_symbols and bv.metadata
    polls = []
    original = adapter.remove_annotations

    def cancel_after_two_polls(view, cancelled=None):
        assert cancelled is not None and cancelled() is False  # the task passes its own Cancel button

        def flag():
            polls.append(1)
            return len(polls) > 2

        return original(view, cancelled=flag)

    monkeypatch.setattr(adapter, "CANCEL_POLL", 1)
    monkeypatch.setattr(plugin.adapter, "remove_annotations", cancel_after_two_polls)
    task = plugin.remove_command(bv)
    assert task.finished and "cancelled; nothing was changed" in task.text
    assert len(polls) == 3 and bv.reverted == 1  # stopped inside the undo group, which was reverted
    assert _state_of(bv) == before
    assert any(level == "warn" and "cancelled" in text for level, text, _n in bn.LOG)
    monkeypatch.undo()
    assert plugin.remove_command(bv).text.startswith("COM GUID Resolver annotations: removed ")  # view released


def test_remove_annotations_cancelled_before_it_starts():
    bv = cs.build_view()
    plugin.resolve_view(bv)
    before = _state_of(bv)
    summary = adapter.remove_annotations(bv, cancelled=lambda: True)
    assert summary.cancelled and summary.symbols == 0 and _state_of(bv) == before


def test_name_guid_refuses_to_save_past_the_database_limits(registered, tmp_path, monkeypatch):
    path = tmp_path / "mine.json"
    prepared = GUIDDatabase([(cs.UNKNOWN_IID, GUIDInfo("Old", "IID")),
                             (cs.CLSID_WBEMLOCATOR, GUIDInfo("Mine", "CLSID"))], source="mine")
    storage.save_database(prepared, path)
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    set_paths([str(path)])
    monkeypatch.setattr(core_database, "MAX_ENTRIES", prepared.entry_count)  # the file is full
    bv = cs.build_view()
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    bn.queue_response("get_choice_input", 1)
    bn.queue_response("get_text_line_input", "SampleImplant")
    text = plugin.name_guid_command(bv, address).text
    assert text == f"Not saved: {path} would exceed the GUID database limits; it was left unchanged."
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before and address not in bv.user_symbols
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mine.json"]
    monkeypatch.setattr(core_database, "MAX_DOCUMENT_BYTES", len(prepared.to_bytes(compress=False)))  # too large
    monkeypatch.setattr(core_database, "MAX_ENTRIES", 250_000)
    bn.queue_response("get_choice_input", 1)
    bn.queue_response("get_text_line_input", "SampleImplant")
    assert plugin.name_guid_command(bv, address).text.startswith("Not saved: ")
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before
    monkeypatch.undo()
    set_paths([str(path)])
    bn.queue_response("get_choice_input", 1)
    bn.queue_response("get_text_line_input", "SampleImplant")
    assert plugin.name_guid_command(bv, address).text.startswith(f"Saved {cs.UNKNOWN_CLSID} as CLSID_SampleImplant")
    assert storage.load_database(path).lookup(cs.UNKNOWN_CLSID) == GUIDInfo("SampleImplant", "CLSID")


def test_name_guid_reports_an_unwritable_file(registered, tmp_path, monkeypatch):
    path = tmp_path / "mine.json.gz"
    set_paths([str(path)])

    def broken_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(storage.os, "replace", broken_replace)
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "IMine")
    text = plugin.name_guid_command(cs.build_view(), cs.guid_address(cs.UNKNOWN_IID)).text
    assert text.startswith(f"Not saved: {path} could not be written (disk full)")
    assert text.endswith("(an unfinished .tmp-*.part file may remain next to it)") and not path.exists()


# --------------------------------------------------------------------------- per-address work in the background


def _in_command_task():
    import sys
    frame = sys._getframe(1)
    while frame is not None:
        if frame.f_code.co_name == "run" and isinstance(frame.f_locals.get("self"), plugin._CommandTask):
            return True
        frame = frame.f_back
    return False


def test_per_address_commands_load_and_save_databases_in_a_background_task(registered, tmp_path, monkeypatch):
    calls = []
    real_current, real_load, real_save = plugin.current_database, storage.load_database, storage.save_database

    def spy(name, real):
        def wrapper(*args, **kwargs):
            calls.append((name, _in_command_task()))
            return real(*args, **kwargs)
        return wrapper

    monkeypatch.setattr(plugin, "current_database", spy("current_database", real_current))
    monkeypatch.setattr(storage, "load_database", spy("load_database", real_load))
    monkeypatch.setattr(storage, "save_database", spy("save_database", real_save))
    bv = cs.build_view()
    task = plugin.identify_command(bv, cs.guid_address(cs.IID_IMEDIACONTROL))
    assert isinstance(task, plugin._CommandTask) and task.can_cancel and task.finished
    task = plugin.define_guid_command(bv, cs.guid_address(cs.IID_ITASKSERVICE))
    assert isinstance(task, plugin._CommandTask) and task.text.endswith("typed as IID")
    assert [name for name, _inside in calls] == ["current_database"] * 2 and all(inside for _n, inside in calls)
    path = tmp_path / "mine.json"
    storage.save_database(GUIDDatabase([(cs.UNKNOWN_IID, GUIDInfo("Old", "IID"))], source="mine"), path)
    calls.clear()
    set_paths([str(path)])
    bn.queue_response("get_choice_input", 1)
    bn.queue_response("get_text_line_input", "SampleImplant")
    task = plugin.name_guid_command(bv, cs.guid_address(cs.UNKNOWN_CLSID))
    assert isinstance(task, plugin._CommandTask) and task.text.startswith(f"Saved {cs.UNKNOWN_CLSID}")
    assert {"load_database", "save_database", "current_database"} <= {name for name, _inside in calls}
    assert all(inside for _name, inside in calls)  # none of the work ran in the command callback
    assert plugin._claim(bv)  # the task released the view
    plugin._release(bv)


def test_name_guid_asks_about_code_before_it_starts_the_work(registered, tmp_path):
    path = tmp_path / "mine.json"
    set_paths([str(path)])
    bv = cs.build_view()
    address = cs.TEXT + 0x40
    bv.write_bytes(address, cs.UNKNOWN_IID.to_bytes())
    bn.STATE["ui"] = True
    bn.queue_response("get_choice_input", 0)
    bn.queue_response("get_text_line_input", "IInCode")
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    task = plugin.name_guid_command(bv, address)
    question = next(m for m in bn.MESSAGES if m[2] == bn.MessageBoxButtonSet.YesNoButtonSet)
    assert question[1].startswith(f"<p>{cs.UNKNOWN_IID} will be saved as IID_IInCode in {path}.")
    assert "The GUID was not defined" in task.text and storage.load_database(path).lookup(cs.UNKNOWN_IID)


def test_interface_type_commands_claim_the_view():
    bv = cs.build_view()
    assert plugin._claim(bv)  # a run or a removal is changing the view
    bn.queue_response("get_text_line_input", "IStream")
    assert plugin.define_interfaces_command(bv) is None
    assert plugin.define_interface_command(bv) is None
    assert bv.user_types == {}  # nothing was defined while the other writer held the view
    assert sum(1 for _l, text, _n in bn.LOG if text == plugin.BUSY_TEXT) == 2
    plugin._release(bv)
    assert plugin.define_interfaces_command(bv).text.startswith("defined: ")
    bn.queue_response("get_text_line_input", "IStream")
    assert plugin.define_interface_command(bv).text == "IStream already exists in this view; nothing was changed."
    assert plugin._claim(bv)  # both tasks released the view when they ended
    plugin._release(bv)
