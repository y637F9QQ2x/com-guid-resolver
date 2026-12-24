"""Stale annotations: a run removes only what it examined again and no longer found (provenance records)."""

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.database import load_bundled
from com_guid.core.guid import GUID
from com_guid.core.naming import COMMENT_PREFIX

UNKNOWN_MANUAL = GUID.from_string("{0BADC0DE-1234-4567-89AB-CDEF01234567}")


@pytest.fixture(scope="module")
def database():
    return load_bundled()


def run(bv, database, functions=None, **options):
    return adapter.run(bv, database, adapter.RunOptions(**options), functions=functions)


def names(bv):
    return {address: symbol.name for address, symbol in bv.user_symbols.items()}


def variables(bv):
    return {f.name: {i: (t.text, n) for i, (t, n) in f.user_vars.items()} for f in bv.functions}


def function_named(bv, name):
    return next(f for f in bv.functions if f.name == name)


def origins(bv):
    return dict(adapter._load_state(bv).origins)


# --------------------------------------------------------------------------- the manual definitions that whole-view runs keep


def test_manual_definitions_survive_whole_view_runs(database):
    """Define GUID Here on an unknown GUID and on a known GUID at an unaligned address: a whole-view run (alignment 4)
    sees neither, and must keep both because the bytes did not change."""
    bv = cs.build_view()
    unknown_at, unaligned_at = cs.RDATA + 0x200, cs.RDATA + 0x231
    bv.write_bytes(unknown_at, UNKNOWN_MANUAL.to_bytes())
    bv.write_bytes(unaligned_at, cs.IID_IDISPATCH.to_bytes())
    assert adapter.define_guid_at(bv, unknown_at, database).named == "GUID_0BADC0DE_1234_4567_89AB_CDEF01234567"
    assert adapter.define_guid_at(bv, unaligned_at, database).named == "IID_IDispatch"
    assert "manual" in origins(bv)[f"s:{unaligned_at:x}"].split()
    for _ in range(2):
        result = run(bv, database)
        assert result.summary.stale_removed == 0
        assert names(bv)[unknown_at] == "GUID_0BADC0DE_1234_4567_89AB_CDEF01234567"
        assert names(bv)[unaligned_at] == "IID_IDispatch"
        assert unknown_at in bv.data_vars and unaligned_at in bv.data_vars
    # Once the GUID is gone from the bytes, the manual definition is stale like any other.
    bv.write_bytes(unaligned_at, bytes(16))
    result = run(bv, database)
    assert result.summary.stale_removed == 1 and unaligned_at not in bv.user_symbols
    assert unaligned_at not in bv.data_vars and names(bv)[unknown_at].startswith("GUID_0BADC0DE")
    assert f"s:{unaligned_at:x}" not in origins(bv)


def test_manual_definition_at_a_scanned_address_keeps_both_origins(database):
    bv = cs.build_view()
    address = cs.guid_address(cs.IID_IWBEMLOCATOR)
    run(bv, database, resolve_calls=False)
    adapter.define_guid_at(bv, address, database)
    tokens = set(origins(bv)[f"s:{address:x}"].split())
    assert {"scan", "manual", "g=" + cs.IID_IWBEMLOCATOR.to_bytes().hex()} == tokens
    # A database without the GUID: the scan origin is dropped, the manual one keeps the symbol.
    empty = type(database)()
    result = run(bv, empty, resolve_calls=False)
    assert names(bv)[address] == "IID_IWbemLocator" and set(origins(bv)[f"s:{address:x}"].split()) == {
        "manual", "g=" + cs.IID_IWBEMLOCATOR.to_bytes().hex()}
    assert result.summary.stale_removed == 6  # the other six scanned GUIDs are no longer known


# --------------------------------------------------------------------------- settings that do not re-examine


@pytest.mark.parametrize("options", [dict(resolve_calls=False), dict(name_unknown_guids=False), dict(alignment=16),
                                     dict(alignment=1), dict(type_variables=False), dict(comment_calls=False,
                                                                                         tag_calls=False),
                                     dict(name_guids=False), dict(follow_methods=False, resolve_wrappers=False)],
                         ids=["resolveCalls off", "nameUnknownGuids off", "alignment 16", "alignment 1",
                              "typeVariables off", "comments and tags off", "nameGuids off", "no methods/wrappers"])
def test_a_second_run_with_other_settings_keeps_everything(database, options):
    bv = cs.build_view()
    run(bv, database)
    before_names = names(bv)
    before_vars = variables(bv)
    before_comments = {f.name: dict(f.comments) for f in bv.functions}
    before_tags = {f.name: list(f.tags) for f in bv.functions}
    assert {"CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF", "IID_FEDCBA98_7654_4321_8FED_CBA987654321",
            "g_pTaskService"} <= set(before_names.values())
    result = run(bv, database, **options)
    assert result.summary.stale_removed == 0
    assert names(bv) == before_names
    assert cs.GLOBAL_LOCATOR in bv.data_vars and str(bv.data_vars[cs.GLOBAL_LOCATOR].type) == "ITaskService*"
    assert variables(bv) == before_vars
    data_types = {a: str(v.type) for a, v in bv.data_vars.items()}
    assert data_types[cs.guid_address(cs.IID_IMEDIACONTROL)] == "GUID"  # still typed as the LIBID it was named
    if options.get("comment_calls", True) and options.get("type_variables", True):
        assert {f.name: dict(f.comments) for f in bv.functions} == before_comments
    elif options.get("comment_calls", True):  # rewritten to say what this run did, but still there
        assert {f.name: set(f.comments) for f in bv.functions} == {k: set(v) for k, v in before_comments.items()}
    tag_sites = {k: sorted(t[0] for t in v) for k, v in before_tags.items()}
    assert {f.name: sorted(t[0] for t in f.tags) for f in bv.functions} == tag_sites  # no tag was removed
    if options.get("tag_calls", True) and options.get("type_variables", True):
        assert {f.name: sorted(f.tags) for f in bv.functions} == {k: sorted(v) for k, v in before_tags.items()}


def test_a_call_derived_name_is_not_undone_by_the_scan_alone(database):
    bv = cs.build_view()
    address = cs.guid_address(cs.IID_IMEDIACONTROL)
    run(bv, database)
    assert names(bv)[address] == "LIBID_QuartzNetTypeLib"  # LoadRegTypeLib's argument
    preview = adapter.run(bv, database, adapter.RunOptions(resolve_calls=False), preview=True)
    predicted = next(a for a in preview.annotations if a.annotation.address == address).outcome
    result = run(bv, database, resolve_calls=False)
    entry = next(a for a in result.annotations if a.annotation.address == address)
    assert entry.outcome == predicted == ("existing name LIBID_QuartzNetTypeLib kept: it came from a call this run "
                                          "did not analyse")
    assert names(bv)[address] == "LIBID_QuartzNetTypeLib"
    # With calls analysed again, and the call gone, the scan decides.
    tasks = function_named(bv, "tasks")
    tasks.set_instructions(list(tasks.mlil.instructions)[:1])
    run(bv, database)
    assert names(bv)[address] == "IID_IMediaControl" and str(bv.data_vars[address].type) == "IID"


def test_function_scope_run_keeps_the_rest_of_the_view(database):
    bv = cs.build_view()
    run(bv, database)
    before = names(bv)
    result = run(bv, database, functions=[function_named(bv, "dynamic")])
    assert result.summary.stale_removed == 0 and names(bv) == before


# --------------------------------------------------------------------------- re-examined and gone: complete teardown


def test_a_removed_call_takes_all_its_annotations_with_it(database):
    bv = cs.build_view()
    run(bv, database)
    main = function_named(bv, "main")
    unknown_clsid, unknown_iid = cs.guid_address(cs.UNKNOWN_CLSID), cs.guid_address(cs.UNKNOWN_IID)
    assert names(bv)[unknown_clsid].startswith("CLSID_12345678") and main.comments[cs.TEXT + 0x30]
    assert any(t[0] == cs.TEXT + 0x30 for t in main.tags) and "pUnknown" in {n for _t, n in main.user_vars.values()}
    main.comments[cs.TEXT + 0x30] = "my note\n" + main.comments[cs.TEXT + 0x30]
    # The program is patched: the third call of main is gone.
    instructions = list(main.mlil.instructions)[:3]
    main.set_instructions(instructions)
    result = run(bv, database)
    assert unknown_clsid not in bv.user_symbols and unknown_iid not in bv.user_symbols
    assert unknown_clsid not in bv.data_vars and unknown_iid not in bv.data_vars
    assert main.comments[cs.TEXT + 0x30] == "my note"  # the user's text stays
    assert not any(t[0] == cs.TEXT + 0x30 for t in main.tags)
    assert "pUnknown" not in {n for _t, n in main.user_vars.values()}
    assert {n for _t, n in main.user_vars.values()} == {"pWbemLocator", "pWbemServices"}
    # 2 GUID symbols + 1 variable + 1 call comment/tag
    assert result.summary.stale_removed == 4
    assert names(bv)[cs.guid_address(cs.CLSID_WBEMLOCATOR)] == "CLSID_WbemLocator"


def test_a_global_out_pointer_is_retired_with_its_call_in_a_function_scope_run(database):
    bv = cs.build_view()
    run(bv, database)
    tasks = function_named(bv, "tasks")
    tasks.set_instructions(list(tasks.mlil.instructions)[1:])  # CoCreateInstance(..., &g_pTaskService) removed
    result = run(bv, database, functions=[tasks])
    assert cs.GLOBAL_LOCATOR not in bv.user_symbols and cs.GLOBAL_LOCATOR not in bv.data_vars
    assert COMMENT_PREFIX not in tasks.comments.get(cs.TEXT + 0x110, "")
    # CLSID_TaskScheduler and IID_ITaskService were also found by the scan, which a function run does not repeat.
    assert names(bv)[cs.guid_address(cs.CLSID_TASKSCHEDULER)] == "CLSID_TaskScheduler"
    assert result.summary.stale_removed == 2  # the global and the call's comment/tag


def test_methods_are_not_retired_while_method_following_is_off(database):
    bv = cs.build_view()
    run(bv, database)
    typed = variables(bv)
    assert "pWbemServices" in {n for _i, (_t, n) in typed["main"].items()}  # found by QueryInterface
    result = run(bv, database, follow_methods=False)
    assert result.summary.stale_removed == 0 and variables(bv) == typed


def test_a_failed_call_analysis_is_not_taken_as_gone(database, monkeypatch):
    bv = cs.build_view()
    run(bv, database)
    before = names(bv)
    original = adapter._Analysis.classify

    def broken(self, instr):
        if instr.address == cs.TEXT + 0x30:
            raise RuntimeError("odd instruction")
        return original(self, instr)

    monkeypatch.setattr(adapter._Analysis, "classify", broken)
    result = run(bv, database)
    assert result.summary.stale_removed == 0 and names(bv) == before


def test_missing_mlil_is_not_taken_as_gone(database):
    bv = cs.build_view()
    run(bv, database)
    before = names(bv)
    function_named(bv, "main")._mlil_error = RuntimeError("no MLIL yet")
    assert run(bv, database).summary.stale_removed == 0 and names(bv) == before


def test_a_truncated_scan_does_not_retire_scan_results(database, monkeypatch):
    bv = cs.build_view()
    run(bv, database, resolve_calls=False)
    before = names(bv)
    monkeypatch.setattr(adapter, "MAX_MATCHES", 2)
    assert run(bv, database, resolve_calls=False).summary.stale_removed == 0 and names(bv) == before


def test_annotations_without_a_record_are_left_alone(database):
    """Metadata of an earlier version (no origins) must not lead to removals."""
    bv = cs.build_view()
    run(bv, database)
    state = bv.metadata.pop(adapter.STATE_KEY)  # as an earlier version stored it: plain maps, no origins
    bv.metadata[adapter.SYMBOLS_KEY] = state["symbols"]
    bv.metadata[adapter.VARIABLES_KEY] = state["variables"]
    tasks = function_named(bv, "tasks")
    tasks.set_instructions(list(tasks.mlil.instructions)[1:])
    result = run(bv, database)
    assert result.summary.stale_removed == 0 and cs.GLOBAL_LOCATOR in bv.user_symbols
    assert f"s:{cs.GLOBAL_LOCATOR:x}" not in origins(bv)  # not re-planned: stays untracked
    assert f"s:{cs.guid_address(cs.IID_IWBEMLOCATOR):x}" in origins(bv)  # re-planned: tracked again


def test_a_renamed_symbol_is_never_removed(database):
    bv = cs.build_view()
    run(bv, database)
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, "CLSID_MyOwnName"))
    main = function_named(bv, "main")
    main.set_instructions(list(main.mlil.instructions)[:3])
    run(bv, database)
    assert names(bv)[address] == "CLSID_MyOwnName" and address in bv.data_vars


def test_removal_command_forgets_the_records(database):
    bv = cs.build_view()
    run(bv, database)
    assert origins(bv)
    adapter.remove_annotations(bv)
    assert adapter.ORIGINS_KEY not in bv.metadata and adapter.STATE_KEY not in bv.metadata and bv.metadata == {}


def test_examined_covers_unknown_and_malformed_tokens():
    bv = cs.build_view()
    examined = adapter._Examined(bv, scan=True, alignment=4, ranges=[(cs.RDATA, cs.IDATA)], resolve_calls=True,
                                 follow_methods=True, resolve_wrappers=True, complete={cs.TEXT})
    assert examined.covers("scan", cs.RDATA + 4) and not examined.covers("scan", cs.RDATA + 2)
    assert not examined.covers("scan", cs.IDATA - 8)  # 16 bytes do not fit before the end of the range
    assert not examined.covers("scan", None) and not examined.covers("manual", cs.RDATA)
    assert examined.covers(f"api@{cs.TEXT + 0x10:x}", None)
    assert not examined.covers(f"api@{cs.TEXT + 0x110:x}", None)  # in "tasks", which was not analysed
    assert not examined.covers("api@zz", None) and not examined.covers("future@10", None)
    assert not examined.covers(f"wrapper@{cs.TEXT + 0x10:x}", None)  # which wrapper is unknown
    assert examined.covers(f"wrapper@{cs.TEXT + 0x10:x}/{cs.TEXT:x}", None)
    assert examined.covers(f"param@{cs.TEXT:x}", None) and not examined.covers(f"param@{cs.TEXT + 0x100:x}", None)
    assert not examined.covers(f"compare@{cs.TEXT + 0x10:x}", None)  # DllGetClassObject was not examined
    off = adapter._Examined(bv, complete={cs.TEXT})
    assert not off.covers(f"api@{cs.TEXT + 0x10:x}", None) and not off.covers("scan", cs.RDATA)


# --------------------------------------------------------------------------- versioned per-view state


def test_legacy_metadata_is_read_and_replaced_by_the_versioned_state(database):
    bv = cs.build_view()
    run(bv, database)
    state = bv.metadata.pop(adapter.STATE_KEY)
    assert state["format"] == "com-guid-state" and state["version"] == 1
    for key, part in ((adapter.SYMBOLS_KEY, "symbols"), (adapter.VARIABLES_KEY, "variables"),
                      (adapter.ORIGINS_KEY, "origins")):
        bv.metadata[key] = state[part]  # what earlier versions of the plugin stored
    legacy = adapter._load_state(bv)
    assert (legacy.symbols, legacy.variables, legacy.origins) == (state["symbols"], state["variables"],
                                                                  state["origins"])
    assert legacy.writable
    result = run(bv, database)
    summary = result.summary  # the legacy records are recognised as the plugin's own annotations
    assert (summary.stale_removed, summary.guids_named, summary.guid_names_kept, summary.variables_kept) == (0, 0, 0, 0)
    assert set(bv.metadata) == {adapter.STATE_KEY}  # the legacy keys are gone
    stored = bv.metadata[adapter.STATE_KEY]
    assert (stored["format"], stored["version"]) == ("com-guid-state", 1)
    assert (stored["symbols"], stored["variables"]) == (state["symbols"], state["variables"])
    assert set(stored["origins"]) == set(state["origins"])
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    bv.metadata.pop(adapter.STATE_KEY)
    bv.metadata[adapter.SYMBOLS_KEY] = state["symbols"]
    bv.metadata[adapter.ORIGINS_KEY] = state["origins"]
    bv.write_bytes(address, bytes(16))  # the GUID is gone: a legacy record still lets the run retire it
    assert run(bv, database).summary.stale_removed >= 1 and address not in bv.user_symbols


def test_a_newer_state_is_neither_overwritten_nor_used_for_removals(database):
    bv = cs.build_view()
    run(bv, database)
    newer = dict(bv.metadata[adapter.STATE_KEY], version=2, future={"x": "y"})
    bv.metadata[adapter.STATE_KEY] = newer
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    name = bv.user_symbols[address].name
    bv.write_bytes(address, bytes(16))  # would make the symbol stale for this version
    result = run(bv, database)
    assert result.summary.stale_removed == 0 and bv.user_symbols[address].name == name
    assert bv.metadata[adapter.STATE_KEY] == newer
    assert any(level == "warn" and "com_guid.state" in text and "version 2" in text for level, text, _n in bn.LOG)
    adapter.define_guid_at(bv, cs.guid_address(cs.IID_IUNKNOWN), database)
    assert bv.metadata[adapter.STATE_KEY] == newer
    removed = adapter.remove_annotations(bv)
    assert removed.symbols == 0 and bv.user_symbols[address].name == name
    assert bv.metadata[adapter.STATE_KEY] == newer  # kept: it is not this version's to discard


@pytest.mark.parametrize("value", [
    "a string", ["a", "list"], 5, None,
    {"format": "other", "version": 1},
    {"format": "com-guid-state", "version": "1"},
    {"format": "com-guid-state", "version": True},
])
def test_unknown_or_malformed_state_counts_as_empty_and_read_only(value):
    bv = cs.build_view()
    bv.metadata[adapter.STATE_KEY] = value
    state = adapter._load_state(bv)
    assert (state.symbols, state.variables, state.origins, state.writable) == ({}, {}, {}, False)
    adapter._store_state(bv, state)  # a read-only state is never stored
    assert bv.metadata[adapter.STATE_KEY] == value
    assert any(level == "warn" and adapter.STATE_KEY in text for level, text, _n in bn.LOG)
    adapter._store_state(bv, adapter._State({"1": "x"}))  # a writable one replaces it
    assert bv.metadata[adapter.STATE_KEY]["symbols"] == {"1": "x"}


def test_corrupt_members_of_a_current_state_count_as_empty():
    bv = cs.build_view()
    bv.metadata[adapter.STATE_KEY] = {"format": "com-guid-state", "version": 1, "symbols": "not a map",
                                      "variables": ["a", "list"], "origins": {"s:1": 5, "s:2": "scan", "3": None}}
    state = adapter._load_state(bv)
    assert (state.symbols, state.variables, state.origins, state.writable) == ({}, {}, {"s:2": "scan"}, True)
    del bv.metadata[adapter.STATE_KEY]
    bv.metadata[adapter.SYMBOLS_KEY] = "not a dict"  # legacy corruption is tolerated as before
    assert adapter._load_state(bv).symbols == {}
