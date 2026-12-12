"""bn_adapter against the fake Binary Ninja API (tests/fake_binaryninja)."""

import random

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.comcalls import QUERY_INTERFACE, Arg, CallSite, resolve_call
from com_guid.core.database import GUIDDatabase, GUIDInfo, load_bundled
from com_guid.core.guid import GUID, scan_guids
from com_guid.core.naming import COMMENT_PREFIX, GuidAnnotation
from com_guid.core.vtable import COMMON_INTERFACES, KNOWN_VTABLES


@pytest.fixture(scope="module")
def database():
    return load_bundled()


def run(bv, database, **options):
    return adapter.run(bv, database, adapter.RunOptions(**options))


# --------------------------------------------------------------------------- logging / UI helpers


def test_log_and_ui_helpers():
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", adapter.LOGGER_NAME)
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    adapter.show_message("t", "text", error=True)
    assert bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    adapter.show_report(None, "title", "# md", "plain")
    assert bn.REPORTS[-1] == (None, "title", "# md", "plain")
    bv = bn.BinaryView(b"")
    adapter.show_report(bv, "title", "# md", "plain")
    assert bn.REPORTS[-1][0] is bv


def test_ui_probe_failure_is_not_fatal(monkeypatch):
    def broken():
        raise RuntimeError("no ui")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert adapter.ui_enabled() is False


def test_prompts():
    bn.queue_response("get_text_line_input", b"  IWbemLocator  ")
    assert adapter.ask_text("p", "t") == "IWbemLocator"
    bn.queue_response("get_text_line_input", "   ")
    assert adapter.ask_text("p", "t") is None
    assert adapter.ask_text("p", "t") is None
    for answer, expected in ((1, 1), (5, None), (True, None), ("1", None), (None, None)):
        bn.queue_response("get_choice_input", answer)
        assert adapter.ask_choice("p", "t", ["a", "b"]) == expected


# --------------------------------------------------------------------------- reading the view


def test_merge_and_view_ranges():
    assert adapter.merge_ranges([(5, 10), (0, 3), (3, 4), (9, 12), (20, 20)]) == [(0, 4), (5, 12)]
    bv = cs.build_view()
    assert adapter.view_ranges(bv) == [(cs.BASE, cs.BASE + cs.SIZE)]
    assert adapter.view_ranges(bv, executable=False) == [(cs.BASE, cs.TEXT), (cs.RDATA, cs.BASE + cs.SIZE)]
    raw = bn.BinaryView(b"\x00" * 32, start=0x1000, segments=[])
    assert adapter.view_ranges(raw) == [(0x1000, 0x1020)]
    unreadable = bn.BinaryView(b"\x00" * 32, start=0x1000, segments=[bn.Segment(0x1000, 0x1020, 0)])
    assert adapter.view_ranges(unreadable) == []


def test_iter_regions_overlap_keeps_every_16_byte_window_in_one_chunk():
    bv = bn.BinaryView(bytes(range(256)) * 4, start=0x2000)
    regions = list(adapter.iter_regions(bv, [(0x2000, 0x2400)], chunk_size=100))
    assert regions[0].start == 0x2000 and len(regions[0].data) == 100
    assert all(b.start == a.start + len(a.data) - 15 for a, b in zip(regions, regions[1:]))
    assert regions[-1].start + len(regions[-1].data) == 0x2400
    with pytest.raises(ValueError):
        list(adapter.iter_regions(bv, [(0x2000, 0x2010)], chunk_size=15))


def test_find_known_guids_across_chunk_boundaries(database, monkeypatch):
    data = bytearray(4096)
    positions = [0, 96, 120, 4080, 1020, 2044]  # 96 and 120 straddle the boundaries of 64-byte chunks
    for position in positions:
        data[position:position + 16] = cs.IID_IWBEMLOCATOR.to_bytes()
    bv = bn.BinaryView(bytes(data), start=0x10000)
    monkeypatch.setattr(adapter, "CHUNK_SIZE", 64)
    expected = sorted(0x10000 + p for p in positions)
    for chunk in (64, 100, 1024):
        monkeypatch.setattr(adapter, "CHUNK_SIZE", chunk)
        found = adapter.find_known_guids(bv, database, alignment=4)
        assert [m.address for m in found] == expected
        assert {m.info.symbol for m in found} == {"IID_IWbemLocator"}


def test_find_known_guids_limit_progress_and_cancel(database):
    data = cs.IID_IWBEMLOCATOR.to_bytes() * 8
    bv = bn.BinaryView(data, start=0x1000)
    assert len(adapter.find_known_guids(bv, database, limit=3)) == 3
    assert any("stopped after 3" in text for _l, text, _n in bn.LOG)
    progress = []
    adapter.find_known_guids(bv, database, progress=progress.append)
    assert progress and progress[0].startswith("scanning 0x1000")
    assert adapter.find_known_guids(bv, database, cancelled=lambda: True) == []
    broken = adapter.find_known_guids(bv, database, cancelled=lambda: 1 / 0, progress=lambda text: 1 / 0)
    assert len(broken) == 8  # failing callbacks are ignored


def test_read_guid():
    bv = cs.build_view()
    assert adapter.read_guid(bv, cs.guid_address(cs.CLSID_WBEMLOCATOR)) == cs.CLSID_WBEMLOCATOR
    assert adapter.read_guid(bv, cs.BASE + cs.SIZE - 8) is None  # only 8 bytes left
    assert adapter.read_guid(bv, cs.BASE - 0x100) is None
    assert adapter.read_guid(bv, -1) is None and adapter.read_guid(bv, "x") is None
    assert adapter.read_guid(None, 0) is None


def test_find_candidates_requires_references_and_skips_known(database):
    unknown = cs.UNKNOWN_CLSID.to_bytes()
    data = bytearray(0x200)
    data[0x10:0x20] = unknown                                # referenced below
    data[0x40:0x50] = GUID.from_string("{11112222-3333-4444-8555-666677778888}").to_bytes()  # unreferenced
    data[0x80:0x90] = cs.IID_IWBEMLOCATOR.to_bytes()           # known: never a candidate
    bv = bn.BinaryView(bytes(data), start=0x5000)
    bv.add_data_ref(0x5010, 0x5100)
    bv.add_code_ref(0x5080, None, 0x5100)
    # The window at 0x500C (four zero bytes + the GUID's first twelve) also passes the heuristic; it is
    # unreferenced and must not hide the referenced GUID behind it.
    assert scan_guids(bytes(data), alignment=4, base=0x5000)[0][0] == 0x500C
    assert adapter.find_candidates(bv, database) == [(0x5010, cs.UNKNOWN_CLSID)]
    assert adapter.find_candidates(bv, database, limit=0) == []
    assert adapter.find_candidates(bv, database, cancelled=lambda: True) == []
    bv.add_data_ref(0x500C, 0x5104)  # both referenced: the first one wins, without overlap
    assert [a for a, _g in adapter.find_candidates(bv, database)] == [0x500C]
    code = bn.BinaryView(bytes(data), start=0x5000, segments=[bn.Segment(0x5000, 0x5200)])  # executable
    code.add_data_ref(0x5010, 0x5100)
    assert adapter.find_candidates(code, database) == []


# --------------------------------------------------------------------------- finding calls


def test_import_targets():
    bv = cs.build_view()
    bv.add_auto_symbol(bn.SymbolType.ImportedFunctionSymbol, 0x9000, "_CoCreateInstance@20")
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, 0x9008, "MessageBoxW")
    bv.add_auto_symbol(bn.SymbolType.FunctionSymbol, 0x9010, "SHCoCreateInstance")
    bv.add_auto_symbol(bn.SymbolType.ExternalSymbol, 0x9018, "CoGetObject", raw_name="__imp_CoGetObject")
    thunk = bv.add_function(0x9100, 0x9108, name="sub_9100", is_thunk=True)
    bv.add_code_ref(cs.IAT_COCREATEINSTANCE, thunk, 0x9100)
    targets = adapter.import_targets(bv)
    assert targets[cs.IAT_COCREATEINSTANCE] == "CoCreateInstance"
    assert targets[cs.IAT_COGETCLASSOBJECT] == "CoGetClassObject"
    assert targets[cs.IAT_LOADREGTYPELIB] == "LoadRegTypeLib"
    assert targets[0x9000] == "CoCreateInstance" and targets[0x9010] == "SHCoCreateInstance"
    assert targets[0x9018] == "CoGetObject"
    assert targets[0x9100] == "CoCreateInstance"  # the thunk
    assert 0x9008 not in targets


def test_import_targets_survive_api_errors(monkeypatch):
    bv = cs.build_view()

    def broken(*args, **kwargs):
        raise RuntimeError("api")

    monkeypatch.setattr(bv, "get_symbols_of_type", broken)
    monkeypatch.setattr(bv, "get_symbols_by_name", broken)
    assert adapter.import_targets(bv) == {}


def test_candidate_functions_are_unique_sorted_and_capped():
    bv = cs.build_view()
    functions = adapter.candidate_functions(bv, [cs.IAT_COCREATEINSTANCE, cs.IAT_LOADREGTYPELIB, 0xDEAD])
    assert [f.name for f in functions] == ["main", "tasks", "dynamic"]
    assert len(adapter.candidate_functions(bv, [cs.IAT_COCREATEINSTANCE], limit=1)) == 1
    bv.add_code_ref(0x7777, None, 0x1)  # a reference without a function
    assert adapter.candidate_functions(bv, [0x7777]) == []


def test_call_sites_in_the_sample(database):
    bv = cs.build_view()
    targets = adapter.import_targets(bv)
    main = bv.get_function_at(cs.TEXT)
    sites = [found.site for found in adapter.call_sites(bv, main, targets)]
    assert [(s.address, s.api) for s in sites] == [(cs.TEXT + 0x10, "CoCreateInstance"),
                                                  (cs.TEXT + 0x20, QUERY_INTERFACE),
                                                  (cs.TEXT + 0x30, "CoCreateInstance")]
    first = sites[0]
    assert first.args[0] == Arg.const(cs.guid_address(cs.CLSID_WBEMLOCATOR))
    assert first.args[4].kind == "address_of" and first.args[4].var.name == "var_18"
    assert first.function == "main"


def _single_call(dest, params, arch="x86_64", targets=None, operation=bn.MediumLevelILOperation.MLIL_CALL):
    bv = bn.BinaryView(b"\x00" * 64, start=0x400000, arch=arch)
    function = bv.add_function(0x400000, name="f")
    v = function.add_var("var_8")
    function.set_instructions([cs.call(0x400010, dest(v) if callable(dest) else dest,
                                       params(v) if callable(params) else params, operation)])
    return bv, function, adapter.call_sites(bv, function, targets or {0x9000: "CoCreateInstance"})


@pytest.mark.parametrize("dest", [
    cs.imported(0x9000), cs.const_ptr(0x9000), cs.extern_ptr(0x9000), cs.load(cs.const_ptr(0x9000)),
    cs.var(None, bn.RegisterValue(bn.RegisterValueType.ImportedAddressValue, 0x9000)),
])
def test_direct_call_forms(dest):
    _bv, _f, found = _single_call(dest, [cs.const_ptr(0x1000)])
    assert [f.site.api for f in found] == ["CoCreateInstance"]


@pytest.mark.parametrize("operation", [bn.MediumLevelILOperation.MLIL_TAILCALL,
                                       bn.MediumLevelILOperation.MLIL_CALL_UNTYPED,
                                       bn.MediumLevelILOperation.MLIL_TAILCALL_UNTYPED])
def test_other_call_operations(operation):
    _bv, _f, found = _single_call(cs.imported(0x9000), [], operation=operation)
    assert len(found) == 1


@pytest.mark.parametrize("dest, expected", [
    (lambda v: cs.load(cs.load(cs.var(v))), [QUERY_INTERFACE]),
    (lambda v: cs.load(cs.var(v)), []),  # v is a vtable pointer of unknown origin: the object is not This
    (lambda v: cs.load_struct(cs.load_struct(cs.var(v), 0), 0), [QUERY_INTERFACE]),
    (lambda v: cs.load_struct(cs.var(v), 0x18), []),                 # slot 3, not QueryInterface
    (lambda v: cs.load(cs.add(cs.load(cs.var(v)), cs.const(0x18))), []),
    (lambda v: cs.var(v), []),                                       # call rax
    (lambda v: cs.const_ptr(0x5555), []),                            # some other direct call
])
def test_vtable_slot_zero_detection(dest, expected):
    _bv, _f, found = _single_call(dest, lambda v: [cs.var(v), cs.const_ptr(0x10), cs.address_of(v)])
    assert [f.site.api for f in found] == expected


def test_vtable_pointer_loaded_from_this_is_query_interface():
    bv = bn.BinaryView(b"\x00" * 64, start=0x400000)
    function = bv.add_function(0x400000, name="f")
    obj, rax, out = function.add_var("obj"), function.add_var("rax"), function.add_var("out")
    function.set_instructions([cs.set_var(0x400008, rax, cs.load(cs.var(obj))),
                               cs.call(0x400010, cs.load(cs.var(rax)), [cs.var(obj), cs.const_ptr(0x10),
                                                                       cs.address_of(out)])])
    assert [f.site.api for f in adapter.call_sites(bv, function, {})] == [QUERY_INTERFACE]


def test_argument_conversion_and_32_bit_masking():
    _bv, _f, found = _single_call(
        cs.imported(0x9000),
        lambda v: [cs.const_ptr(-0x10), cs.address_of_field(v, 8), cs.var(v, bn.RegisterValue(
            bn.RegisterValueType.ConstantPointerValue, 0x401000)), cs.var(v), cs.nop(0), "not an instruction"],
        arch="x86", targets={0x9000: "CoCreateInstance"})
    args = found[0].site.args
    assert args[0] == Arg.const(0xFFFFFFF0)
    assert args[1].kind == "address_of" and args[1].value == 8
    assert args[2] == Arg.const(0x401000)
    assert args[3] == Arg.other() and args[4] == Arg.other() and args[5] == Arg.other()


def test_functions_without_mlil_and_odd_instructions_are_skipped():
    bv = bn.BinaryView(b"\x00" * 64, start=0x400000)
    broken = bv.add_function(0x400000, mlil_error=RuntimeError("no IL"))
    assert adapter.call_sites(bv, broken, {}) == []
    odd = bv.add_function(0x400100)
    odd.set_instructions([bn.MediumLevelILInstruction(bn.MediumLevelILOperation.MLIL_CALL, address=0x400110)])
    assert adapter.call_sites(bv, odd, {}) == []  # no dest/params attributes: skipped, not fatal


# --------------------------------------------------------------------------- types


def test_type_manager_lookup_order():
    bv = cs.build_view(library_types=["IUnknown"])
    types = adapter.TypeManager(bv)
    assert types.calling_convention is None
    assert types.exists("GUID")              # platform type
    assert types.exists("IUnknown")          # type library, imported on demand
    assert bv.imported_types == ["IUnknown"]
    assert not types.exists("IWbemLocator")
    assert "GUID" in types.view and "Nope" not in types.view and 5 not in types.view
    assert list(types.view) == [] and len(types.view) == 0
    assert adapter.TypeManager(cs.build_view(arch="x86")).calling_convention == "__stdcall"


def test_ensure_interfaces_defines_bundled_vtables_once():
    bv = cs.build_view()
    types = adapter.TypeManager(bv)
    usable = types.ensure_interfaces(["IWbemLocator", "IWbemServices", "IUnknown", "IMadeUp", ""])
    assert usable == {"IWbemLocator", "IWbemServices", "IUnknown"}
    assert set(types.defined) == {"REFIID", "IWbemLocator", "IWbemLocatorVtbl", "IWbemServices",
                                  "IWbemServicesVtbl", "IUnknown", "IUnknownVtbl"}
    vtbl = bv.user_types["IWbemServicesVtbl"]
    assert vtbl.member_names == [m.name for m in KNOWN_VTABLES["IWbemServices"].methods]
    assert bv.user_types["IWbemLocator"].member_names == ["lpVtbl"]
    assert len(bv.parse_calls) == 1
    again = adapter.TypeManager(bv)
    assert again.ensure_interfaces(["IWbemLocator"]) == {"IWbemLocator"} and again.defined == []


def test_ensure_interfaces_without_windows_types_uses_fallbacks():
    bv = cs.build_view(windows=False)
    types = adapter.TypeManager(bv)
    assert types.ensure_interfaces(["ITaskService"]) == {"ITaskService"}
    for name in ("HRESULT", "BSTR", "VARIANT", "tagVARIANT", "DISPPARAMS", "EXCEPINFO", "GUID", "_GUID", "REFIID"):
        assert name in bv.user_types, name
    assert bv.user_types["ITaskServiceVtbl"].member_names[10] == "Connect"


def test_x86_vtables_use_stdcall():
    bv = cs.build_view(arch="x86")
    adapter.TypeManager(bv).ensure_interfaces(["IUnknown"])
    assert "(__stdcall *QueryInterface)" in bv.parse_calls[0]
    pointer = bv.user_types["IUnknownVtbl"].members[0][1]
    assert pointer.target.calling_convention == "__stdcall"


def test_rejected_definitions_are_reported_not_raised(monkeypatch):
    bv = cs.build_view()

    def reject(text, *args, **kwargs):
        raise SyntaxError("unknown type name 'REFIID'")

    monkeypatch.setattr(bv, "parse_types_from_string", reject)
    types = adapter.TypeManager(bv)
    assert types.ensure_interfaces(["IWbemLocator"]) == set()
    assert types.failures and any("rejected" in text for _l, text, _n in bn.LOG)


def test_partial_parse_results_and_define_errors(monkeypatch):
    bv = cs.build_view()
    real_parse = bv.parse_types_from_string

    def partial(text, *args, **kwargs):
        result = real_parse(text)
        result.types = {k: v for k, v in result.types.items() if str(k) != "IUnknownVtbl"}
        return result

    monkeypatch.setattr(bv, "parse_types_from_string", partial)
    types = adapter.TypeManager(bv)
    assert types.ensure_interfaces(["IUnknown"]) == {"IUnknown"}
    assert "IUnknownVtbl missing from the parse result" in types.failures
    real_define = bv.define_user_type

    def refuse(name, type_obj):
        if str(name) == "IWbemLocatorVtbl":
            raise RuntimeError("refused")
        real_define(name, type_obj)

    monkeypatch.setattr(bv, "define_user_type", refuse)
    assert types.ensure_interfaces(["IWbemLocator"]) == {"IWbemLocator"}
    assert any("refused" in failure for failure in types.failures)


def test_guid_type_names():
    windows = adapter.TypeManager(cs.build_view())
    assert windows.guid_type_name("IID") == "IID" and windows.guid_type_name("CLSID") == "CLSID"
    assert windows.guid_type_name("LIBID") == "GUID" and windows.guid_type_name("GUID") == "GUID"
    bare_view = cs.build_view(windows=False)
    bare = adapter.TypeManager(bare_view)
    assert bare.guid_type_name("IID") == "GUID"
    assert bare_view.user_types["_GUID"].member_names == ["Data1", "Data2", "Data3", "Data4"]
    assert bare.parse("GUID").text == "GUID" and bare.parse("Nope*") is None and bare.parse("Nope*") is None


# --------------------------------------------------------------------------- whole runs


def test_full_run_on_the_sample(database):
    bv = cs.build_view()
    result = run(bv, database)
    assert not result.cancelled
    symbols = {address: symbol.name for address, symbol in bv.user_symbols.items()}
    assert symbols[cs.guid_address(cs.CLSID_WBEMLOCATOR)] == "CLSID_WbemLocator"
    assert symbols[cs.guid_address(cs.IID_IWBEMLOCATOR)] == "IID_IWbemLocator"
    assert symbols[cs.guid_address(cs.CLSID_TASKSCHEDULER)] == "CLSID_TaskScheduler"  # 4- but not 16-aligned
    assert symbols[cs.guid_address(cs.UNKNOWN_CLSID)] == "CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF"
    assert symbols[cs.guid_address(cs.UNKNOWN_IID)] == "IID_FEDCBA98_7654_4321_8FED_CBA987654321"
    assert symbols[cs.guid_address(cs.IID_IMEDIACONTROL)] == "LIBID_QuartzNetTypeLib"  # role from LoadRegTypeLib
    assert symbols[cs.GLOBAL_LOCATOR] == "g_pTaskService"
    data_types = {address: var.type.text for address, var in bv.data_vars.items()}
    assert data_types[cs.guid_address(cs.CLSID_WBEMLOCATOR)] == "CLSID"
    assert data_types[cs.guid_address(cs.IID_IWBEMLOCATOR)] == "IID"
    assert data_types[cs.guid_address(cs.IID_IMEDIACONTROL)] == "GUID"
    assert data_types[cs.GLOBAL_LOCATOR] == "ITaskService*"
    main = bv.get_function_at(cs.TEXT)
    names_and_types = {bn_name: (t.text, name) for bn_name, (t, name) in main.user_vars.items()}
    assert sorted(names_and_types.values()) == [("IUnknown*", "pUnknown"), ("IWbemLocator*", "pWbemLocator"),
                                                ("IWbemServices*", "pWbemServices")]
    assert main.comments[cs.TEXT + 0x10] == (f"{COMMENT_PREFIX} CoCreateInstance(CLSID_WbemLocator, "
                                             "IID_IWbemLocator) -> IWbemLocator*")
    assert main.comments[cs.TEXT + 0x20].endswith("QueryInterface(IID_IWbemServices) -> IWbemServices*")
    tasks = bv.get_function_at(cs.TEXT + 0x100)
    assert [(t.text, n) for t, n in tasks.user_vars.values()] == [("ITypeLib*", "pTypeLib")]  # from the catalog
    dynamic = bv.get_function_at(cs.TEXT + 0x200)
    assert dynamic.comments[cs.TEXT + 0x210] == f"{COMMENT_PREFIX} CoCreateInstance(CLSID ?, IID ?)"
    assert dynamic.user_vars == {}
    assert {"IWbemLocator", "IWbemServices", "ITaskService", "IUnknown", "REFIID", "ITypeLib"} <= set(bv.user_types)
    assert bv.undo_groups == 1 and bv.open_undo is None and bv.analysis_updates == 1
    counts = result.summary.as_counts()
    assert counts["variables typed"] == 4 and counts["global out-pointers typed"] == 1 and counts["errors"] == 0
    applied = {c.call.site.address: c for c in result.calls}
    assert applied[cs.TEXT + 0x10].type_source == "known" and applied[cs.TEXT + 0x10].variable == "pWbemLocator"
    assert applied[cs.TEXT + 0x30].type_source == "fallback"
    assert applied[cs.TEXT + 0x210].note == "out-pointer is not the address of a variable or global; not typed"
    state = adapter._load_state(bv)
    assert state.symbols[f"{cs.guid_address(cs.CLSID_WBEMLOCATOR):x}"] == "CLSID_WbemLocator"
    assert len(state.variables) == 4
    assert set(bv.metadata) == {adapter.STATE_KEY} and bv.metadata[adapter.STATE_KEY]["version"] == 1


def test_second_run_is_idempotent(database):
    bv = cs.build_view()
    run(bv, database)
    symbols = {a: s.name for a, s in bv.user_symbols.items()}
    types = dict(bv.user_types)
    variables = {f.start: dict(f.user_vars) for f in bv.functions}
    comments = {f.start: dict(f.comments) for f in bv.functions}
    result = run(bv, database)
    assert {a: s.name for a, s in bv.user_symbols.items()} == symbols
    assert bv.user_types.keys() == types.keys() and len(bv.parse_calls) == 1
    assert {f.start: {k: (t.text, n) for k, (t, n) in f.user_vars.items()} for f in bv.functions} == \
        {start: {k: (t.text, n) for k, (t, n) in v.items()} for start, v in variables.items()}
    assert {f.start: dict(f.comments) for f in bv.functions} == comments
    assert result.summary.variables_kept == 0 and result.summary.guid_names_kept == 0


def test_user_names_and_user_variables_are_kept(database):
    bv = cs.build_view()
    address = cs.guid_address(cs.IID_IWBEMLOCATOR)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, "my_locator_iid"))
    bv.add_auto_symbol(bn.SymbolType.DataSymbol, cs.guid_address(cs.CLSID_WBEMLOCATOR), "pdb_name")
    main = bv.get_function_at(cs.TEXT)
    main.create_user_var(main.vars[0], bn.Type("named", "void*"), "my_pointer")
    bv.data_vars[cs.guid_address(cs.IID_IWBEMSERVICES)] = bn.DataVariable(
        bv, cs.guid_address(cs.IID_IWBEMSERVICES), bn.Type("named", "char[16]"), False)
    result = run(bv, database)
    assert bv.get_symbol_at(address).name == "my_locator_iid"
    assert bv.get_symbol_at(cs.guid_address(cs.CLSID_WBEMLOCATOR)).name == "pdb_name"
    assert main.user_vars[main.vars[0].identifier][1] == "my_pointer"
    assert bv.data_vars[cs.guid_address(cs.IID_IWBEMSERVICES)].type.text == "char[16]"
    assert result.summary.guid_names_kept == 2 and result.summary.variables_kept == 1
    applied = {c.call.site.address: c for c in result.calls}
    assert applied[cs.TEXT + 0x10].note == "user-defined variable kept" and applied[cs.TEXT + 0x10].type_name is None
    assert main.comments[cs.TEXT + 0x10].endswith("-> IWbemLocator (not typed: user-defined variable kept)")


def test_duplicate_guid_copies_get_unique_names(database):
    data = cs.IID_IUNKNOWN.to_bytes() + bytes(16) + cs.IID_IUNKNOWN.to_bytes()
    bv = bn.BinaryView(data, start=0x3000)
    run(bv, database, resolve_calls=False)
    assert bv.user_symbols[0x3000].name == "IID_IUnknown"
    assert bv.user_symbols[0x3020].name == "IID_IUnknown_3020"


def test_existing_symbol_elsewhere_forces_a_suffix(database):
    bv = bn.BinaryView(cs.IID_IUNKNOWN.to_bytes(), start=0x3000)
    bv.add_auto_symbol(bn.SymbolType.DataSymbol, 0x9999, "IID_IUnknown")
    run(bv, database, resolve_calls=False)
    assert bv.user_symbols[0x3000].name == "IID_IUnknown_3000"


def test_guids_inside_functions_are_skipped(database):
    bv = bn.BinaryView(cs.IID_IUNKNOWN.to_bytes() + bytes(16), start=0x3000)
    bv.add_function(0x3000, 0x3020)
    result = run(bv, database, resolve_calls=False)
    assert bv.user_symbols == {} and bv.data_vars == {} and result.summary.guids_in_code == 1


def test_options_switch_features_off(database):
    bv = cs.build_view()
    result = run(bv, database, name_guids=False, comment_calls=False, type_variables=False)
    assert bv.user_symbols == {} and bv.data_vars == {} and bv.user_types == {}
    assert all(not f.comments and not f.user_vars for f in bv.functions)
    assert len(result.calls) == 6 and result.annotations


def test_no_renaming_no_fallback_no_unknown_names(database):
    bv = cs.build_view()
    run(bv, database, rename_variables=False, fallback_iunknown=False, name_unknown_guids=False)
    main = bv.get_function_at(cs.TEXT)
    assert sorted((t.text, n) for t, n in main.user_vars.values()) == [("IWbemLocator*", "var_18"),
                                                                     ("IWbemServices*", "var_20")]
    assert cs.guid_address(cs.UNKNOWN_CLSID) not in bv.user_symbols
    assert "IUnknown" not in bv.user_types


def test_comment_guids_option(database):
    bv = cs.build_view()
    bv.comments[cs.guid_address(cs.IID_IMEDIACONTROL)] = "analyst note"
    run(bv, database, comment_guids=True, resolve_calls=False)
    assert bv.comments[cs.guid_address(cs.CLSID_WBEMLOCATOR)] == \
        f"{COMMENT_PREFIX} {{4590F811-1D3A-11D0-891F-00AA004B2E24}} CLSID_WbemLocator"
    assert bv.comments[cs.guid_address(cs.IID_IMEDIACONTROL)] == (
        f"analyst note\n{COMMENT_PREFIX} {{56A868B1-0AD4-11CE-B03A-0020AF0BA770}} IID_IMediaControl "
        "(also LIBID_QuartzNetTypeLib)")


def test_cancelled_runs_change_nothing(database):
    bv = cs.build_view()
    calls = []

    def cancelled():
        calls.append(1)
        return len(calls) > 3

    result = adapter.run(bv, database, adapter.RunOptions(), cancelled=cancelled)
    assert result.cancelled and bv.mutations == [] and bv.metadata == {}


def test_function_scope(database):
    bv = cs.build_view()
    tasks = bv.get_function_at(cs.TEXT + 0x100)
    result = adapter.run(bv, database, adapter.RunOptions(), functions=[tasks])
    assert result.matches == []
    assert {c.call.site.address for c in result.calls} == {cs.TEXT + 0x110, cs.TEXT + 0x120}
    assert set(bv.user_symbols) == {cs.guid_address(cs.CLSID_TASKSCHEDULER), cs.guid_address(cs.IID_ITASKSERVICE),
                                    cs.guid_address(cs.IID_IMEDIACONTROL), cs.GLOBAL_LOCATOR}
    assert bv.get_function_at(cs.TEXT).comments == {}


def test_report_candidates(database):
    bv = cs.build_view()
    candidate = cs.RDATA + 0x100
    bv.write_bytes(candidate, GUID.from_string("{11112222-3333-4444-8555-666677778888}").to_bytes())
    bv.add_data_ref(candidate, cs.DATA)
    result = run(bv, database, report_candidates=True)
    assert result.candidates == [(candidate, GUID.from_string("{11112222-3333-4444-8555-666677778888}"))]
    assert candidate not in bv.user_symbols


def test_errors_in_one_annotation_do_not_stop_the_others(database, monkeypatch):
    bv = cs.build_view()
    real = bv.define_user_data_var

    def flaky(address, var_type, name=None):
        if address == cs.guid_address(cs.IID_IWBEMLOCATOR):
            raise RuntimeError("read-only")
        return real(address, var_type, name)

    monkeypatch.setattr(bv, "define_user_data_var", flaky)
    result = run(bv, database)
    assert result.summary.errors == 1
    assert bv.user_symbols[cs.guid_address(cs.CLSID_WBEMLOCATOR)].name == "CLSID_WbemLocator"
    assert any("could not annotate the GUID" in text for _l, text, _n in bn.LOG)


def test_errors_while_applying_a_call_are_counted(database, monkeypatch):
    bv = cs.build_view()
    main = bv.get_function_at(cs.TEXT)

    def broken(*args, **kwargs):
        raise RuntimeError("locked")

    monkeypatch.setattr(main, "create_user_var", broken)
    result = run(bv, database)
    notes = {c.call.site.address: c.note for c in result.calls}
    assert notes[cs.TEXT + 0x10] == "error: locked" and result.summary.errors == 3


def test_global_out_pointer_cases(database):
    bv = cs.build_view()
    bv.add_function(cs.GLOBAL_LOCATOR, cs.GLOBAL_LOCATOR + 8, name="code_there")
    result = run(bv, database)
    note = {c.call.site.address: c.note for c in result.calls}[cs.TEXT + 0x110]
    assert note == "out-pointer points into code; not typed"
    other = cs.build_view()
    other.data_vars[cs.GLOBAL_LOCATOR] = bn.DataVariable(other, cs.GLOBAL_LOCATOR, bn.Type("named", "void*"), False)
    other_result = run(other, database)
    assert {c.call.site.address: c.note for c in other_result.calls}[cs.TEXT + 0x110] == \
        "existing user data variable kept"
    named = cs.build_view()
    named.add_auto_symbol(bn.SymbolType.DataSymbol, cs.GLOBAL_LOCATOR, "g_service")
    named_result = run(named, database)
    applied = {c.call.site.address: c for c in named_result.calls}[cs.TEXT + 0x110]
    assert applied.note == "existing name kept: g_service" and applied.type_name == "ITaskService"
    assert named.get_symbol_at(cs.GLOBAL_LOCATOR).name == "g_service"


def test_field_out_pointer_and_unparsable_type(database, monkeypatch):
    bv = bn.BinaryView(cs.CLSID_WBEMLOCATOR.to_bytes() + cs.IID_IWBEMLOCATOR.to_bytes(), start=0x3000)
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, 0x9000, "CoCreateInstance")
    function = bv.add_function(0x500000, name="f")
    v = function.add_var("var_10")
    function.set_instructions([cs.call(0x500010, cs.imported(0x9000), [
        cs.const_ptr(0x3000), cs.const(0), cs.const(1), cs.const_ptr(0x3010), cs.address_of_field(v, 8)])])
    bv.add_code_ref(0x9000, function, 0x500010)
    result = run(bv, database)
    assert result.calls[0].note == "out-pointer is a field of a variable; not typed"
    again = bn.BinaryView(cs.CLSID_WBEMLOCATOR.to_bytes() + cs.IID_IWBEMLOCATOR.to_bytes(), start=0x3000)
    monkeypatch.setattr(adapter.TypeManager, "parse", lambda self, text: None)
    assert adapter.apply_calls(again, [result.calls[0].call], {}, adapter.RunOptions(),
                               adapter.TypeManager(again), adapter.ApplySummary(), {}, {})[0].note == \
        "IWbemLocator* could not be parsed"


def test_metadata_problems_are_tolerated(database, monkeypatch):
    bv = cs.build_view()
    bv.metadata[adapter.SYMBOLS_KEY] = "not a dict"

    def broken_store(key, md, flags=None, isAuto=None):
        raise RuntimeError("no metadata")

    monkeypatch.setattr(bv, "store_metadata", broken_store)
    assert run(bv, database).summary.errors == 0
    bv2 = cs.build_view()

    def broken_query(key):
        raise RuntimeError("corrupt")

    monkeypatch.setattr(bv2, "query_metadata", broken_query)
    assert run(bv2, database).summary.errors == 0


def test_views_without_optional_api(database):
    class Minimal:
        """Only what a run strictly needs; no undo, metadata, platform or analysis hooks."""

        def __init__(self, data):
            self.inner = bn.BinaryView(data, start=0x1000, windows=False)
            self.start, self.end, self.segments = 0x1000, 0x1000 + len(data), self.inner.segments
            for name in ("read", "get_functions_containing", "get_data_var_at", "define_user_data_var",
                         "get_symbol_at", "get_symbols_by_name", "define_user_symbol", "get_type_by_name",
                         "parse_types_from_string", "parse_type_string", "define_user_type", "get_code_refs",
                         "get_symbols_of_type", "get_comment_at", "set_comment_at"):
                setattr(self, name, getattr(self.inner, name))

    view = Minimal(cs.IID_IUNKNOWN.to_bytes())
    run(view, database)
    assert view.inner.user_symbols[0x1000].name == "IID_IUnknown"


def test_begin_commit_undo_fallback(database):
    bv = cs.build_view()
    bv.undoable_transaction = None
    run(bv, database)
    assert bv.undo_groups == 1


def test_resolve_calls_limit(database, monkeypatch):
    bv = cs.build_view()
    monkeypatch.setattr(adapter, "MAX_CALL_SITES", 2)
    calls, _owners = adapter.resolve_calls(bv, database, bv.functions, adapter.import_targets(bv))
    assert len(calls) == 2 and any("only the first 2" in text for _l, text, _n in bn.LOG)
    assert adapter.resolve_calls(bv, database, bv.functions, {}, cancelled=lambda: True) == ([], {})


# --------------------------------------------------------------------------- single-purpose commands


def test_define_guid_at(database):
    bv = cs.build_view()
    result = adapter.define_guid_at(bv, cs.guid_address(cs.CLSID_WBEMLOCATOR), database)
    assert result.annotation.symbol == "CLSID_WbemLocator" and result.annotation.known
    assert result.typed and result.named == "CLSID_WbemLocator" and result.kept_name is None
    assert bv.data_vars[cs.guid_address(cs.CLSID_WBEMLOCATOR)].type.text == "CLSID"
    assert result.message() == (f"0x{cs.guid_address(cs.CLSID_WBEMLOCATOR):x}: {cs.CLSID_WBEMLOCATOR} is "
                                "CLSID_WbemLocator; symbol CLSID_WbemLocator written; typed as CLSID")
    unknown_address = cs.RDATA + 0x200
    bv.write_bytes(unknown_address, cs.UNKNOWN_IID.to_bytes())
    unknown = adapter.define_guid_at(bv, unknown_address, database)
    assert unknown.annotation.symbol == "GUID_FEDCBA98_7654_4321_8FED_CBA987654321" and not unknown.annotation.known
    assert unknown.message() == (f"0x{unknown_address:x}: {cs.UNKNOWN_IID} is not in the GUID database; symbol "
                                 "GUID_FEDCBA98_7654_4321_8FED_CBA987654321 written; typed as GUID")
    assert bv.data_vars[unknown_address].type.text == "GUID"
    assert adapter.define_guid_at(bv, cs.BASE + cs.SIZE - 4, database) is None
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, cs.RDATA + 0x80, "mine"))
    kept = adapter.define_guid_at(bv, cs.RDATA + 0x80, database)
    assert bv.get_symbol_at(cs.RDATA + 0x80).name == "mine"
    assert kept.named is None and kept.kept_name == "mine" and "existing name mine kept" in kept.message()


def test_define_known_interfaces():
    bv = cs.build_view()
    defined, present = adapter.define_known_interfaces(bv)
    assert set(COMMON_INTERFACES) <= set(defined) and present == []
    assert adapter.define_known_interfaces(bv) == ([], sorted(COMMON_INTERFACES))


def test_describe_guid(database):
    assert adapter.describe_guid(database, cs.IID_IMEDIACONTROL) == (
        "{56A868B1-0AD4-11CE-B03A-0020AF0BA770}: IID_IMediaControl, LIBID_QuartzNetTypeLib")
    assert adapter.describe_guid(GUIDDatabase(), cs.IID_IUNKNOWN).endswith("not in the GUID database")


def test_apply_guid_annotations_with_unknown_role_uses_guid_type():
    bv = cs.build_view()
    annotation = GuidAnnotation(cs.RDATA + 0x300, cs.UNKNOWN_IID, "GUID", "GUID_X", False)
    summary = adapter.ApplySummary()
    adapter.apply_guid_annotations(bv, [annotation], adapter.RunOptions(), adapter.TypeManager(bv), summary, {})
    assert bv.data_vars[cs.RDATA + 0x300].type.text == "GUID" and summary.guids_named == 1


def test_query_interface_resolution_end_to_end(database):
    bv = cs.build_view()
    site = adapter.call_sites(bv, bv.get_function_at(cs.TEXT), adapter.import_targets(bv))[1].site
    call = resolve_call(site, lambda a: adapter.read_guid(bv, a), database)
    assert call.interface == "IWbemServices" and call.iid.info == GUIDInfo("IWbemServices", "IID")
    unknown_iid = CallSite(1, QUERY_INTERFACE, (Arg.other(), Arg.const(cs.guid_address(cs.UNKNOWN_IID)),
                                                Arg.address_of("o")))
    plausible = resolve_call(unknown_iid, lambda a: adapter.read_guid(bv, a), database)
    assert plausible.interface is None and plausible.iid.symbol == "IID_FEDCBA98_7654_4321_8FED_CBA987654321"
    bv.write_bytes(cs.RDATA + 0x300, b"\x01" * 16)  # not a plausible GUID
    noise = CallSite(1, QUERY_INTERFACE, (Arg.other(), Arg.const(cs.RDATA + 0x300), Arg.address_of("o")))
    assert resolve_call(noise, lambda a: adapter.read_guid(bv, a), database) is None


# --------------------------------------------------------------------------- robustness against API failures


def _raise(*args, **kwargs):
    raise RuntimeError("api failure")


def test_read_guid_rejects_odd_api_results():
    class OddView:
        def read(self, address, length):
            return [999] * 16  # bytes() of this raises ValueError

    assert adapter.read_guid(OddView(), 0) is None

    class RaisingView:
        def read(self, address, length):
            raise RuntimeError("unmapped")

    assert adapter.read_guid(RaisingView(), 0) is None


def test_pointer_mask_defaults_to_64_bit():
    assert adapter._pointer_mask(bn.BinaryView(b"", arch=None)) == (1 << 64) - 1
    view = bn.BinaryView(b"", arch="x86")
    assert adapter._pointer_mask(view) == (1 << 32) - 1
    view.arch.address_size = 0
    assert adapter._pointer_mask(view) == (1 << 64) - 1


def test_reference_checks_tolerate_missing_or_failing_getters():
    class NoRefs:
        pass

    assert adapter._has_references(NoRefs(), 0) is False
    bv = bn.BinaryView(b"")
    bv.get_code_refs = _raise
    bv.add_data_ref(0x10, 0x20)
    assert adapter._has_references(bv, 0x10) is True
    bv.get_data_refs = _raise
    assert adapter._has_references(bv, 0x10) is False


def test_candidate_limit_inside_a_region(database):
    data = bytearray(0x100)
    first = GUID.from_string("{11112222-3333-4444-8555-666677778888}")
    second = GUID.from_string("{99990000-1111-4222-8333-444455556666}")
    data[0x00:0x10] = first.to_bytes()
    data[0x40:0x50] = second.to_bytes()
    bv = bn.BinaryView(bytes(data), start=0x8000)
    bv.add_data_ref(0x8000, 0x9000)
    bv.add_data_ref(0x8040, 0x9000)
    assert adapter.find_candidates(bv, database, limit=1) == [(0x8000, first)]
    assert len(adapter.find_candidates(bv, database)) == 2


def test_import_targets_with_partial_enums_and_failing_refs(monkeypatch):
    bv = cs.build_view()

    class Symbols:
        ImportAddressSymbol = bn.SymbolType.ImportAddressSymbol
        DataSymbol = bn.SymbolType.DataSymbol

    monkeypatch.setattr(adapter.bn, "SymbolType", Symbols)
    bv.get_code_refs = _raise
    odd = bn.auto_symbol(bn.SymbolType.ImportAddressSymbol, 0, "CoGetObject")
    odd.address = "not an int"
    bv.auto_symbols.append(odd)
    targets = adapter.import_targets(bv)
    assert targets[cs.IAT_COCREATEINSTANCE] == "CoCreateInstance" and "not an int" not in targets


def test_candidate_functions_skip_failing_references():
    bv = cs.build_view()
    real = bv.get_code_refs

    def flaky(address, length=None, max_items=None):
        if address == cs.IAT_LOADREGTYPELIB:
            raise RuntimeError("api failure")
        return real(address)

    bv.get_code_refs = flaky
    names = [f.name for f in adapter.candidate_functions(bv, [cs.IAT_LOADREGTYPELIB, cs.IAT_COCREATEINSTANCE])]
    assert names == ["main", "tasks", "dynamic"]


def test_calls_with_non_instruction_destinations_are_ignored():
    bv = bn.BinaryView(b"\x00" * 64, start=0x400000)
    function = bv.add_function(0x400000)
    function.set_instructions([cs.call(0x400010, object(), [])])
    assert adapter.call_sites(bv, function, {}) == []
    assert adapter._is_vtable_slot0(None) is False


def test_type_manager_tolerates_failing_lookups():
    bv = cs.build_view()
    bv.get_type_by_name = _raise
    types = adapter.TypeManager(bv)
    assert types.exists("GUID") is True  # the platform still answers
    assert types.define(adapter.TypeBundle("", ())) is True


def test_run_survives_failing_view_queries(database):
    bv = cs.build_view()
    for name in ("get_functions_containing", "get_data_var_at", "get_symbols_by_name", "get_symbol_at",
                 "update_analysis"):
        setattr(bv, name, _raise)
    for function in bv.functions:
        function.is_var_user_defined = _raise
    result = run(bv, database)
    assert result.summary.errors == 0
    assert bv.user_symbols[cs.guid_address(cs.CLSID_WBEMLOCATOR)].name == "CLSID_WbemLocator"


def test_variable_listing_failures_do_not_block_renaming(database, monkeypatch):
    bv = cs.build_view()
    monkeypatch.setattr(bn.Function, "vars", property(_raise))
    run(bv, database)
    main = bv.get_function_at(cs.TEXT)
    assert sorted(n for _t, n in main.user_vars.values()) == ["pUnknown", "pWbemLocator", "pWbemServices"]


def test_two_pointers_to_the_same_interface_get_distinct_names(database):
    bv = cs.build_view()
    main = bv.get_function_at(cs.TEXT)
    extra = main.add_var("var_40")
    instructions = list(main.mlil.instructions) + [cs.call(cs.TEXT + 0x40, cs.imported(cs.IAT_COCREATEINSTANCE), [
        cs.const_ptr(cs.guid_address(cs.CLSID_WBEMLOCATOR)), cs.const(0), cs.const(1),
        cs.const_ptr(cs.guid_address(cs.IID_IWBEMLOCATOR)), cs.address_of(extra)])]
    main.set_instructions(instructions)
    bv.add_code_ref(cs.IAT_COCREATEINSTANCE, main, cs.TEXT + 0x40)
    run(bv, database)
    assert main.user_vars[extra.identifier][1] == "pWbemLocator_2"


def test_rejected_type_definitions_leave_variables_untyped(database, monkeypatch):
    bv = cs.build_view()

    def reject(text, *args, **kwargs):
        raise SyntaxError("rejected")

    monkeypatch.setattr(bv, "parse_types_from_string", reject)
    result = run(bv, database)
    applied = {c.call.site.address: c for c in result.calls}
    assert applied[cs.TEXT + 0x10].type_name is None and applied[cs.TEXT + 0x10].type_source == "none"
    assert bv.get_function_at(cs.TEXT).comments[cs.TEXT + 0x10].endswith(
        "-> IWbemLocator (not typed: type IWbemLocator could not be defined)")
    assert bv.data_vars[cs.guid_address(cs.CLSID_WBEMLOCATOR)].type.text == "CLSID"  # platform types still work


def test_query_interface_with_unknown_iid(database):
    bv = cs.build_view()
    main = bv.get_function_at(cs.TEXT)
    v, w = main.add_var("var_50"), main.add_var("var_58")
    bv.write_bytes(cs.RDATA + 0x300, b"\x01" * 16)  # not a plausible GUID
    main.set_instructions(list(main.mlil.instructions) + [
        cs.call(cs.TEXT + 0x50, cs.load(cs.load(cs.var(v))), [cs.var(v), cs.const_ptr(cs.guid_address(cs.UNKNOWN_IID)),
                                                              cs.address_of(w)]),
        cs.call(cs.TEXT + 0x58, cs.load(cs.load(cs.var(v))), [cs.var(v), cs.const_ptr(cs.RDATA + 0x300),
                                                              cs.address_of(w)])])
    result = run(bv, database)
    found = {c.call.site.address: c for c in result.calls}
    assert cs.TEXT + 0x50 in found and found[cs.TEXT + 0x50].type_name == "IUnknown"  # plausible: typed IUnknown*
    assert cs.TEXT + 0x58 not in found  # 16 equal bytes: not an IID


def test_apply_calls_without_a_function_comments_the_view(database):
    bv = cs.build_view()
    site = adapter.call_sites(bv, bv.get_function_at(cs.TEXT), adapter.import_targets(bv))[0].site
    call = resolve_call(site, lambda a: adapter.read_guid(bv, a), database)
    applied = adapter.apply_calls(bv, [call], {}, adapter.RunOptions(), adapter.TypeManager(bv),
                                  adapter.ApplySummary(), {}, {})
    assert applied[0].type_name is None and bv.comments[cs.TEXT + 0x10].startswith(COMMENT_PREFIX)


def test_comment_only_runs_and_unparsable_guid_types(database, monkeypatch):
    bv = cs.build_view()
    run(bv, database, name_guids=False, comment_guids=True, resolve_calls=False)
    assert bv.user_symbols == {} and bv.comments[cs.guid_address(cs.IID_IWBEMLOCATOR)].startswith(COMMENT_PREFIX)
    other = cs.build_view()
    monkeypatch.setattr(adapter.TypeManager, "parse", lambda self, text: None)
    run(other, database, resolve_calls=False)
    assert other.data_vars == {} and other.user_symbols  # names are still written
    assert adapter.define_guid_at(other, cs.guid_address(cs.CLSID_WBEMLOCATOR), database).annotation.symbol == \
        "CLSID_WbemLocator"


def test_define_guid_at_keeps_user_data_variables(database):
    bv = cs.build_view()
    address = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    bv.data_vars[address] = bn.DataVariable(bv, address, bn.Type("named", "MY_STRUCT"), False)
    adapter.define_guid_at(bv, address, database)
    assert bv.data_vars[address].type.text == "MY_STRUCT"
    assert bv.get_symbol_at(address).name == "CLSID_WbemLocator"


# --------------------------------------------------------------------------- windowed GUID search (Search command)


def _occurrences_reference(data, base, raw, alignment):
    """Every address at which ``raw`` starts in ``data`` (overlapping ones too): the unwindowed scan."""
    return [base + i for i in range(len(data) - len(raw) + 1)
            if data[i:i + len(raw)] == raw and (base + i) % alignment == 0]


def test_find_guid_occurrences_in_windows_matches_one_unwindowed_scan():
    rng = random.Random(42)
    guids = [cs.IID_IWBEMLOCATOR, cs.CLSID_WBEMLOCATOR, cs.UNKNOWN_IID]
    for _ in range(40):
        data = bytearray(rng.randbytes(rng.randrange(16, 1500)))
        for _plant in range(rng.randrange(0, 12)):
            position = rng.randrange(0, len(data) - 15)
            data[position:position + 16] = rng.choice(guids).to_bytes()
        bv = bn.BinaryView(bytes(data), start=0x10000 + rng.randrange(0, 4))
        alignment = rng.choice([1, 2, 4])
        chunk = rng.choice([16, 17, 31, 64, 100, 257])
        windowed = adapter.find_guid_occurrences(bv, guids, None, alignment=alignment, limit=10_000, chunk_size=chunk)
        whole = adapter.find_guid_occurrences(bv, guids, None, alignment=alignment, limit=10_000,
                                              chunk_size=1 << 20)
        reference = {g: _occurrences_reference(bytes(data), bv.start, g.to_bytes(), alignment) for g in guids}
        assert windowed == whole == reference


def test_find_guid_occurrences_across_chunk_boundaries_limit_and_cancel():
    data = bytearray(64 * 80)
    data[57:73] = cs.UNKNOWN_IID.to_bytes()  # unaligned, straddles the boundary of 64-byte chunks
    for number in range(70):
        start = 128 + 48 * number + 3
        data[start:start + 16] = cs.IID_IWBEMLOCATOR.to_bytes()
    bv = bn.BinaryView(bytes(data), start=0x20000)
    progress = []
    found = adapter.find_guid_occurrences(bv, [cs.UNKNOWN_IID, cs.IID_IWBEMLOCATOR, cs.IID_IDISPATCH], None,
                                          chunk_size=64, progress=progress.append)
    assert found[cs.UNKNOWN_IID] == [0x20000 + 57]  # found exactly once
    expected = [0x20000 + 128 + 48 * number + 3 for number in range(64)]
    assert found[cs.IID_IWBEMLOCATOR] == expected  # at most 64, the first ones in address order
    assert found[cs.IID_IDISPATCH] == []
    assert progress and progress[0].startswith("searching 0x20000")
    cancelled = adapter.find_guid_occurrences(bv, [cs.UNKNOWN_IID, cs.IID_IWBEMLOCATOR], None, chunk_size=64,
                                              cancelled=lambda: True)
    assert cancelled == {cs.UNKNOWN_IID: [], cs.IID_IWBEMLOCATOR: []}
    assert adapter.find_guid_occurrences(bv, [GUID.from_bytes(bytes(16))], None) == {}  # the null GUID: never


def test_find_guid_occurrences_reads_in_bounded_chunks():
    bv = bn.BinaryView(bytes(4096), start=0x1000)
    bv.reads.clear()
    adapter.find_guid_occurrences(bv, [cs.IID_IUNKNOWN], None, chunk_size=1024)
    assert bv.reads and max(length for _address, length in bv.reads) <= 1024 + 15


# --------------------------------------------------------------------------- reference checks of GUID-like values


def _random_data_view():
    data = random.Random(7).randbytes(1 << 18)  # high entropy: thousands of structurally plausible windows
    bv = bn.BinaryView(data, start=0x100000)
    calls = []
    original = bv.get_code_refs

    def counting(address, length=None, max_items=None):
        calls.append(address)
        return original(address, length, max_items)

    bv.get_code_refs = counting
    return bv, calls


def test_candidate_reference_checks_poll_cancel_every_256():
    bv, calls = _random_data_view()
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 1  # the poll before the first region says no, the next one says yes

    assert adapter.find_candidates(bv, GUIDDatabase(), cancelled=cancelled) == []
    assert 0 < len(calls) < 256 and len(polls) == 2


def test_candidate_reference_checks_are_capped(monkeypatch):
    bv, calls = _random_data_view()
    monkeypatch.setattr(adapter, "MAX_CANDIDATE_LOOKUPS", 10)
    assert adapter.find_candidates(bv, GUIDDatabase()) == []
    assert len(calls) == 10
    assert any(level == "warn" and "stopped after 10 reference checks" in text for level, text, _n in bn.LOG)
