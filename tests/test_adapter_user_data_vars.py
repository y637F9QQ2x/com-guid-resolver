"""Data variables the user defined: a run never retypes them and removal never deletes them, also after the
plugin has named the address (the symbol is the plugin's, the data variable is not)."""

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.database import load_bundled

USER_TYPE = bn.Type("named", "MY_USER_STRUCT")  # whatever type the user chose


@pytest.fixture(scope="module")
def database():
    return load_bundled()


def run(bv, database, **options):
    return adapter.run(bv, database, adapter.RunOptions(**options))


def data_type(bv, address):
    data_var = bv.get_data_var_at(address)
    return None if data_var is None else (str(data_var.type), data_var.auto_discovered)


def outcome(result, address):
    return next(a.outcome for a in result.annotations if a.annotation.address == address)


def test_a_user_data_variable_at_a_guid_survives_re_runs_and_removal(database):
    """The reported sequence: Resolve, Resolve again, Remove Annotations, on a user data variable without a name."""
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    bv = cs.build_view()
    bv.define_user_data_var(address, USER_TYPE)
    first = run(bv, database)
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)
    assert bv.get_symbol_at(address).name == "CLSID_WbemLocator"
    assert "existing data variable kept" in outcome(first, address)
    second = run(bv, database)
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)  # not replaced by CLSID
    assert "existing data variable kept" in outcome(second, address)
    removed = adapter.remove_annotations(bv)
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)  # not deleted
    assert bv.get_symbol_at(address) is None  # the plugin's own symbol is removed
    assert removed.symbols >= 1
    assert removed.data_variables == len(cs.RDATA_LAYOUT)  # every other GUID and the global out-pointer


def test_the_preview_of_a_re_run_keeps_the_user_data_variable(database):
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    bv = cs.build_view()
    bv.define_user_data_var(address, USER_TYPE)
    run(bv, database)
    result = adapter.run(bv, database, adapter.RunOptions(), preview=True)
    assert outcome(result, address).endswith("existing data variable kept")
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)


def test_a_user_data_variable_at_a_global_out_pointer_survives_re_runs_and_removal(database):
    bv = cs.build_view()
    bv.define_user_data_var(cs.GLOBAL_LOCATOR, USER_TYPE)
    for _ in range(2):
        run(bv, database)
        assert data_type(bv, cs.GLOBAL_LOCATOR) == ("MY_USER_STRUCT", False)
        assert bv.get_symbol_at(cs.GLOBAL_LOCATOR) is None  # the global is left entirely to the user
    assert f"{cs.GLOBAL_LOCATOR:x}" not in adapter._load_state(bv).data_vars
    adapter.remove_annotations(bv)
    assert data_type(bv, cs.GLOBAL_LOCATOR) == ("MY_USER_STRUCT", False)


def test_define_guid_here_keeps_a_user_data_variable_and_removal_keeps_it(database):
    address = cs.guid_address(cs.IID_IUNKNOWN)
    bv = cs.build_view()
    bv.define_user_data_var(address, USER_TYPE)
    for _ in range(2):
        result = adapter.define_guid_at(bv, address, database)
        assert not result.typed and data_type(bv, address) == ("MY_USER_STRUCT", False)
    run(bv, database)
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)
    adapter.remove_annotations(bv)
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)


def test_a_stale_symbol_is_removed_without_the_user_data_variable(database):
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    bv = cs.build_view()
    bv.define_user_data_var(address, USER_TYPE)
    run(bv, database)
    assert bv.get_symbol_at(address) is not None
    bv.write_bytes(address, bytes(16))  # the GUID is gone: the plugin's symbol is stale
    assert run(bv, database).summary.stale_removed >= 1
    assert bv.get_symbol_at(address) is None
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)


def test_unchanged_data_variables_of_the_plugin_are_still_retyped_and_removed(database):
    """A data variable the plugin defined and nobody retyped stays the plugin's: a re-run updates the type the
    plugin gave it (here from an earlier run that assigned GUID) and Remove deletes it."""
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    bv = cs.build_view()
    run(bv, database)
    assert data_type(bv, address) == ("CLSID", False)
    state = adapter._load_state(bv)
    assert state.data_vars[f"{address:x}"] == "CLSID" and f"{cs.GLOBAL_LOCATOR:x}" in state.data_vars
    bv.define_user_data_var(address, bn.Type("named", "GUID"))  # what an earlier run gave the variable
    state.data_vars[f"{address:x}"] = "GUID"
    adapter._store_state(bv, state)
    run(bv, database)
    assert data_type(bv, address) == ("CLSID", False)
    assert adapter._load_state(bv).data_vars[f"{address:x}"] == "CLSID"
    removed = adapter.remove_annotations(bv)
    assert bv.get_data_var_at(address) is None and bv.get_data_var_at(cs.GLOBAL_LOCATOR) is None
    assert removed.data_variables == len(cs.RDATA_LAYOUT) + 1
    assert bv.metadata == {}


def test_a_plugin_data_variable_the_user_retyped_is_never_retyped_or_removed(database):
    """Once the user gives one of the plugin's data variables another type it is the user's."""
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    bv = cs.build_view()
    run(bv, database)
    bv.define_user_data_var(address, USER_TYPE)
    bv.define_user_data_var(cs.GLOBAL_LOCATOR, USER_TYPE)
    bv.define_user_data_var(cs.guid_address(cs.IID_IWBEMLOCATOR), bn.Type("named", "GUID"))  # also a GUID type
    result = run(bv, database)
    assert "existing data variable kept" in outcome(result, address)
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)
    assert data_type(bv, cs.GLOBAL_LOCATOR) == ("MY_USER_STRUCT", False)
    assert data_type(bv, cs.guid_address(cs.IID_IWBEMLOCATOR)) == ("GUID", False)
    preview = adapter.run(bv, database, adapter.RunOptions(), preview=True)
    assert "existing data variable kept" in outcome(preview, address)
    removed = adapter.remove_annotations(bv)
    assert data_type(bv, address) == ("MY_USER_STRUCT", False)
    assert data_type(bv, cs.GLOBAL_LOCATOR) == ("MY_USER_STRUCT", False)
    assert data_type(bv, cs.guid_address(cs.IID_IWBEMLOCATOR)) == ("GUID", False)
    assert bv.get_symbol_at(address) is None and bv.get_symbol_at(cs.GLOBAL_LOCATOR) is None
    assert removed.data_variables == len(cs.RDATA_LAYOUT) - 2  # every other GUID


def test_a_stale_symbol_takes_the_plugins_own_data_variable_with_it(database):
    address = cs.guid_address(cs.UNKNOWN_CLSID)
    bv = cs.build_view()
    run(bv, database)
    assert f"{address:x}" in adapter._load_state(bv).data_vars
    bv.write_bytes(address, bytes(16))
    run(bv, database)
    assert bv.get_symbol_at(address) is None and bv.get_data_var_at(address) is None
    assert f"{address:x}" not in adapter._load_state(bv).data_vars


def test_define_guid_here_records_the_data_variable_it_creates(database):
    address = cs.guid_address(cs.IID_IUNKNOWN)
    bv = cs.build_view()
    assert adapter.define_guid_at(bv, address, database).typed
    assert f"{address:x}" in adapter._load_state(bv).data_vars
    adapter.remove_annotations(bv)
    assert bv.get_data_var_at(address) is None


def legacy_view(database):
    """A view annotated by a version that did not record data variables."""
    bv = cs.build_view()
    run(bv, database)
    stored = dict(bv.metadata[adapter.STATE_KEY])
    stored.pop("data_vars")
    bv.metadata[adapter.STATE_KEY] = stored
    return bv


def test_a_legacy_state_still_owns_the_plugins_unchanged_data_variables(database):
    """Without a record, a data variable at the plugin's symbol is the plugin's when its type is the one the
    plugin assigns to that name; a user data variable or a retyped one is not."""
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    retyped = cs.guid_address(cs.IID_IWBEMSERVICES)
    bv = legacy_view(database)
    bv.define_user_data_var(retyped, USER_TYPE)
    owned = adapter._load_state(bv).data_vars
    assert owned[f"{address:x}"] == "CLSID" and f"{cs.GLOBAL_LOCATOR:x}" in owned
    assert f"{retyped:x}" not in owned
    removed = adapter.remove_annotations(bv)
    assert bv.get_data_var_at(address) is None and bv.get_data_var_at(cs.GLOBAL_LOCATOR) is None
    assert data_type(bv, retyped) == ("MY_USER_STRUCT", False)
    assert removed.data_variables == len(cs.RDATA_LAYOUT)
    assert bv.metadata == {}


def test_a_re_run_on_a_legacy_state_records_the_plugins_data_variables(database):
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    retyped = cs.guid_address(cs.IID_IWBEMSERVICES)
    bv = legacy_view(database)
    bv.define_user_data_var(retyped, USER_TYPE)
    run(bv, database)
    assert data_type(bv, retyped) == ("MY_USER_STRUCT", False)
    stored = bv.metadata[adapter.STATE_KEY]["data_vars"]
    assert stored[f"{address:x}"] == "CLSID" and f"{retyped:x}" not in stored
    adapter.remove_annotations(bv)
    assert bv.get_data_var_at(address) is None
    assert data_type(bv, retyped) == ("MY_USER_STRUCT", False)


def test_a_legacy_state_without_a_symbol_record_owns_no_data_variable(database):
    bv = legacy_view(database)
    stored = dict(bv.metadata[adapter.STATE_KEY])
    stored["symbols"] = {"zz": "CLSID_Bad", f"{cs.DATA:x}": "CLSID_NotThere"}
    bv.metadata[adapter.STATE_KEY] = stored
    assert adapter._load_state(bv).data_vars == {}


@pytest.mark.parametrize("name, text, expected", [
    ("CLSID_WbemLocator", "CLSID", True),
    ("CLSID_WbemLocator", "GUID", True),  # the view had no CLSID type
    ("IID_IUnknown_140003000", "IID", True),
    ("PKEY_Title", "PROPERTYKEY", True),
    ("GUID_0123", "GUID", True),
    ("CLSID_WbemLocator", "IID", False),
    ("CLSID_WbemLocator", "MY_USER_STRUCT", False),
    ("NoRole", "GUID", False),
    ("g_pWbemLocator", "IWbemLocator*", True),
    ("g_pWbemLocator", "IWbemLocator *", True),
    ("g_pWbemLocator_140003000", "IUnknown*", True),  # the IUnknown fallback
    ("g_pWbemLocator", "IWbemServices*", False),
    ("g_pWbemLocator", "MY_USER_STRUCT", False),
    # Binary Ninja prints a pointer to an interface declared as "struct Name" with the keyword
    ("g_pWbemLocator", "struct IWbemLocator*", True),
    ("g_pWbemLocator", "struct IWbemLocator *", True),
    ("g_pWbemLocator_140003000", "struct IUnknown *", True),
    ("g_pWbemLocator", "class IWbemLocator*", True),
    ("g_pWbemLocator", "union IWbemLocator*", True),
    ("g_pWbemLocator", "struct IWbemServices*", False),
    ("g_pWbemLocator", "struct MY_USER_STRUCT*", False),
    ("g_pStructIWbemLocator", "struct IWbemLocator*", False),
    ("g_pWbemLocator", "structIWbemLocator*", False),
])
def test_the_type_the_plugin_assigns_to_a_name(name, text, expected):
    assert adapter._assigned_type(name, 0x140003000, text) is expected


def test_a_corrupt_data_variable_record_counts_as_empty():
    bv = cs.build_view()
    bv.metadata[adapter.STATE_KEY] = {"format": "com-guid-state", "version": 1, "symbols": {}, "variables": {},
                                      "origins": {}, "data_vars": ["not", "a", "map"]}
    state = adapter._load_state(bv)
    assert state.data_vars == {} and state.writable
    bv.metadata[adapter.STATE_KEY]["data_vars"] = {"10": "CLSID", "11": 5, "12": None}
    assert adapter._load_state(bv).data_vars == {"10": "CLSID"}


def struct_pointer(text, tag):
    """A pointer to the struct ``tag`` as real Binary Ninja prints it (the fake prints the parsed text)."""
    return bn.Type("pointer", text, target=bn.Type("named", f"struct {tag}", name=tag))


@pytest.mark.parametrize("text, tag", [("struct ITaskService*", "ITaskService"), ("struct IUnknown *", "IUnknown")])
def test_a_legacy_state_owns_a_global_printed_with_the_struct_keyword(database, text, tag):
    """Real Binary Ninja prints the plugin's global out-pointer as ``struct ITaskService*``: a legacy state still
    owns it, so Remove deletes it."""
    bv = legacy_view(database)
    assert bv.get_symbol_at(cs.GLOBAL_LOCATOR).name == "g_pTaskService"
    bv.define_user_data_var(cs.GLOBAL_LOCATOR, struct_pointer(text, tag))
    assert adapter._load_state(bv).data_vars[f"{cs.GLOBAL_LOCATOR:x}"] == text
    removed = adapter.remove_annotations(bv)
    assert bv.get_data_var_at(cs.GLOBAL_LOCATOR) is None and bv.get_symbol_at(cs.GLOBAL_LOCATOR) is None
    assert removed.data_variables == len(cs.RDATA_LAYOUT) + 1
    assert bv.metadata == {}


@pytest.mark.parametrize("text, tag", [("struct ITaskService*", "ITaskService"), ("struct IUnknown *", "IUnknown")])
def test_a_re_run_on_a_legacy_state_records_a_global_printed_with_the_struct_keyword(database, text, tag):
    bv = legacy_view(database)
    bv.define_user_data_var(cs.GLOBAL_LOCATOR, struct_pointer(text, tag))
    result = run(bv, database)
    assert not any("existing user data variable kept" in (o.note or "") for c in result.calls for o in c.outputs)
    assert f"{cs.GLOBAL_LOCATOR:x}" in bv.metadata[adapter.STATE_KEY]["data_vars"]
    adapter.remove_annotations(bv)
    assert bv.get_data_var_at(cs.GLOBAL_LOCATOR) is None


def test_a_legacy_global_of_another_struct_stays_the_users(database):
    bv = legacy_view(database)
    bv.define_user_data_var(cs.GLOBAL_LOCATOR, struct_pointer("struct IWbemLocator*", "IWbemLocator"))
    assert f"{cs.GLOBAL_LOCATOR:x}" not in adapter._load_state(bv).data_vars
    adapter.remove_annotations(bv)
    assert data_type(bv, cs.GLOBAL_LOCATOR) == ("struct IWbemLocator*", False)


def test_the_recorded_type_is_the_text_binary_ninja_prints(database):
    """Both the GUID and the global record the parsed type's text, so a re-run compares like with like."""
    bv = cs.build_view()
    run(bv, database)
    stored = bv.metadata[adapter.STATE_KEY]["data_vars"]
    for address in (cs.guid_address(cs.CLSID_WBEMLOCATOR), cs.GLOBAL_LOCATOR):
        assert stored[f"{address:x}"] == str(bv.get_data_var_at(address).type)


class _DataVar:
    def __init__(self, type_):
        self.type = type_


@pytest.mark.parametrize("current, expected, owned", [
    (struct_pointer("struct IWbemLocator*", "IWbemLocator"), "IWbemLocator*", True),
    (struct_pointer("struct IWbemLocator *", "IWbemLocator"), "IWbemLocator*", True),
    (struct_pointer("struct IWbemServices*", "IWbemLocator"), "IWbemLocator*", False),
    (bn.Type("named", "CLSID"), "CLSID", True),
    (None, "CLSID", False),
])
def test_the_previewed_type_text_matches_with_or_without_the_struct_keyword(current, expected, owned):
    assert adapter._plugin_data_var(_DataVar(current), "10", {}, expected) is owned
