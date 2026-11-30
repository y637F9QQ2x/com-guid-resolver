"""The preview tells what a run would do (ownership, renames, variables, fallbacks) and changes nothing; the report
says why the call table is empty."""

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.database import load_bundled


@pytest.fixture(scope="module")
def database():
    return load_bundled()


def preview(bv, database, functions=None, **options):
    return adapter.run(bv, database, adapter.RunOptions(**options), functions=functions, preview=True)


def outcomes(result):
    return {entry.annotation.address: entry.outcome for entry in result.annotations}


def snapshot(bv):
    return (dict(bv.user_symbols), dict(bv.data_vars), dict(bv.user_types), dict(bv.metadata), list(bv.imported_types),
            [(dict(f.user_vars), dict(f.comments), list(f.tags)) for f in bv.functions])


def test_preview_of_a_fresh_view(database):
    bv = cs.build_view(library_types=("IWbemLocator",))
    result = preview(bv, database)
    assert bv.mutations == [] and bv.imported_types == [] and bv.user_types == {}  # type libraries untouched
    found = outcomes(result)
    assert found[cs.guid_address(cs.CLSID_WBEMLOCATOR)] == "would be typed CLSID and named"
    assert found[cs.guid_address(cs.UNKNOWN_IID)] == "would be typed IID and named"
    assert found[cs.guid_address(cs.IID_IMEDIACONTROL)] == "would be typed GUID and named"  # the LIBID role
    calls = {c.call.site.address: c for c in result.calls}
    assert (calls[cs.TEXT + 0x10].variable, calls[cs.TEXT + 0x10].type_name) == ("pWbemLocator", "IWbemLocator")
    assert calls[cs.TEXT + 0x10].type_source == "view"  # read from the type library, which is not imported
    assert (calls[cs.TEXT + 0x30].type_name, calls[cs.TEXT + 0x30].type_source) == ("IUnknown", "fallback")
    assert (calls[cs.TEXT + 0x110].variable, calls[cs.TEXT + 0x110].type_name) == ("g_pTaskService", "ITaskService")
    assert calls[cs.TEXT + 0x210].note == "out-pointer is not the address of a variable or global; not typed"
    assert calls[cs.TEXT + 0x20].variable == "pWbemServices"


def test_preview_matches_what_the_run_then_does(database):
    bv = cs.build_view()
    planned = preview(bv, database)
    done = adapter.run(bv, database, adapter.RunOptions())
    by_address = {c.call.site.address: c for c in done.calls}
    for call in planned.calls:
        actual = by_address[call.call.site.address]
        assert (call.variable, call.type_name, call.type_source, call.note) == (
            actual.variable, actual.type_name, actual.type_source, actual.note)


def test_preview_after_a_run_says_nothing_would_change(database):
    bv = cs.build_view()
    adapter.run(bv, database, adapter.RunOptions())
    before = snapshot(bv)
    result = preview(bv, database)
    assert snapshot(bv) == before
    assert set(outcomes(result).values()) == {"no change: already annotated"}


def test_preview_of_an_outdated_plugin_name_and_of_a_user_name(database):
    bv = cs.build_view()
    adapter.run(bv, database, adapter.RunOptions())
    locator = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    services = cs.guid_address(cs.IID_IWBEMSERVICES)
    # The plugin's own name from an older database version, and a name the user gave.
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, locator, "CLSID_OldName"))
    owned = dict(bv.metadata[adapter.SYMBOLS_KEY])
    owned[f"{locator:x}"] = "CLSID_OldName"
    bv.store_metadata(adapter.SYMBOLS_KEY, owned)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, services, "my_services_iid"))
    found = outcomes(preview(bv, database))
    assert found[locator] == "would be renamed from CLSID_OldName to CLSID_WbemLocator"
    assert found[services] == "no change: already annotated; existing name my_services_iid kept"
    adapter.run(bv, database, adapter.RunOptions())
    assert bv.user_symbols[locator].name == "CLSID_WbemLocator"
    assert bv.user_symbols[services].name == "my_services_iid"


def test_preview_with_user_data_and_settings(database):
    bv = cs.build_view()
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    bv.define_user_data_var(address, bn.Type("named", "GUID", name="GUID"))  # the user's own data variable
    bv.mutations.clear()
    assert outcomes(preview(bv, database))[address] == "would be named; existing data variable kept"
    assert outcomes(preview(bv, database, name_guids=False))[address] == (
        "would not be changed: naming is off (setting com_guid.nameGuids)")
    assert outcomes(preview(bv, database, name_guids=False, comment_guids=True))[address] == "would be commented"
    inside = cs.build_view()
    inside.add_function(cs.RDATA, cs.RDATA + 0x20, name="odd")
    assert outcomes(preview(inside, database))[cs.RDATA] == "would be skipped: inside function odd"
    assert bv.mutations == [] and inside.mutations == []


def test_preview_of_names_that_collide(database):
    bv = cs.build_view()
    second = cs.RDATA + 0x300
    bv.write_bytes(second, cs.CLSID_WBEMLOCATOR.to_bytes())
    found = outcomes(preview(bv, database))
    assert found[cs.guid_address(cs.CLSID_WBEMLOCATOR)] == "would be typed CLSID and named"
    assert found[second] == f"would be typed CLSID and named as CLSID_WbemLocator_{second:x}"


def test_preview_without_typing_variables(database):
    result = preview(cs.build_view(), database, type_variables=False)
    assert all(c.type_name is None for c in result.calls)


# --------------------------------------------------------------------------- the empty call table (issue 2)


def test_no_calls_reason_when_call_analysis_is_off(database):
    bv = cs.build_view()  # CoCreateInstance is imported
    result = adapter.run(bv, database, adapter.RunOptions(resolve_calls=False))
    assert result.calls == [] and result.calls_disabled
    assert result.no_calls_reason() == ("COM call analysis is disabled (setting com_guid.resolveCalls), so no calls "
                                        "were analysed.")
    assert any("COM call analysis is disabled" in note for note in result.notes)
    enabled = adapter.RunResult()
    assert "No supported COM API is imported" in enabled.no_calls_reason()
