"""bn_adapter: interface pointers in globals and structure members, interfaces returned as values, plain GUID APIs,
IID_NULL arguments, renameVariables, function-scope GetProcAddress globals and wrappers with a fixed interface."""

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.database import load_bundled
from com_guid.core.guid import GUID
from com_guid.core.naming import COMMENT_PREFIX
from test_adapter_dataflow import DATA, RDATA, Sample, g, imp, var_types

FOLDERID_DESKTOP = GUID.from_string("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}")
CLSID_TASKSCHEDULER, IID_ITASKSERVICE = cs.CLSID_TASKSCHEDULER, cs.IID_ITASKSERVICE
GLOBAL = DATA + 0x40


@pytest.fixture(scope="module")
def database():
    return load_bundled()


def run(bv, database, functions=None, **options):
    return adapter.run(bv, database, adapter.RunOptions(**options), functions=functions)


def by_api(result):
    return {c.call.spec.name: c for c in result.calls}


def task_sample():
    return Sample(guids=(CLSID_TASKSCHEDULER, IID_ITASKSERVICE), imports=("CoCreateInstance",))


def create_into_global(sample, f, address=GLOBAL):
    return cs.call(f.start, imp(sample, "CoCreateInstance"), [g(sample, CLSID_TASKSCHEDULER), cs.const(0),
                                                              cs.const(1), g(sample, IID_ITASKSERVICE),
                                                              cs.const_ptr(address)])


def get_folder_through_global(f, folder, address=GLOBAL, at=0x20):
    """``rcx = g_pSvc; rax = *rcx; rax->GetFolder(rcx, 0, &folder)`` (ITaskService::GetFolder is slot 7)."""
    rcx, rax = f.add_var("rcx"), f.add_var("rax")
    a = f.start + at
    return [cs.set_var(a, rcx, cs.load(cs.const_ptr(address))),
            cs.set_var(a + 4, rax, cs.load(cs.var(rcx))),
            cs.call(a + 8, cs.load(cs.add(cs.var(rax), cs.const(0x38))), [cs.var(rcx), cs.const(0),
                                                                         cs.address_of(folder)])]


# --------------------------------------------------------------------------- interfaces in globals (issue 5)


def test_methods_on_a_global_in_the_same_function(database):
    sample = task_sample()

    def build(f):
        folder = f.add_var("var_10")
        return [create_into_global(sample, f)] + get_folder_through_global(f, folder), [
            (sample.iat["CoCreateInstance"], f.start)]

    function = sample.function("tasks", build)
    result = run(sample.bv, database)
    calls = by_api(result)
    assert set(calls) == {"CoCreateInstance", "ITaskService::GetFolder"}
    assert calls["ITaskService::GetFolder"].type_name == "ITaskFolder"
    assert var_types(function) == {"pTaskFolder": "ITaskFolder*"}
    assert function.comments[function.start + 0x28] == (f"{COMMENT_PREFIX} ITaskService::GetFolder() -> "
                                                        "ITaskFolder*")
    assert sample.bv.user_symbols[GLOBAL].name == "g_pTaskService"


def test_methods_on_a_global_filled_by_another_function(database):
    """The user comes first (analysed first); it is analysed again once the initialiser typed the global."""
    sample = task_sample()

    def use(f):
        folder = f.add_var("var_10")
        return get_folder_through_global(f, folder, at=0), [(GLOBAL, f.start)]

    user = sample.function("use", use)
    sample.function("init", lambda f: ([create_into_global(sample, f)], [(sample.iat["CoCreateInstance"], f.start)]))
    sample.bv.add_code_ref(sample.iat["CoCreateInstance"], user, user.start)  # makes "use" a candidate too
    result = run(sample.bv, database)
    assert "ITaskService::GetFolder" in by_api(result)
    assert var_types(user) == {"pTaskFolder": "ITaskFolder*"}


def test_methods_on_a_global_typed_by_an_earlier_run(database):
    """Resolve COM Calls in Current Function on the user alone: the global's data-variable type tells the
    interface."""
    sample = task_sample()
    user = sample.function("use", lambda f: (get_folder_through_global(f, f.add_var("var_10"), at=0), []))
    sample.function("init", lambda f: ([create_into_global(sample, f)], [(sample.iat["CoCreateInstance"], f.start)]))
    run(sample.bv, database)
    assert var_types(user) == {}  # not a candidate of the whole-view run (nothing COM is referenced there)
    assert str(sample.bv.data_vars[GLOBAL].type) == "ITaskService*"
    result = run(sample.bv, database, functions=[user])
    assert [c.call.spec.name for c in result.calls] == ["ITaskService::GetFolder"]
    assert var_types(user) == {"pTaskFolder": "ITaskFolder*"}


def test_a_global_whose_interface_stays_unknown(database):
    sample = task_sample()
    user = sample.function("use", lambda f: (get_folder_through_global(f, f.add_var("var_10"), at=0), []))
    assert run(sample.bv, database, functions=[user]).calls == []


def test_methods_on_a_structure_member_in_the_same_function(database):
    """CoCreateInstance(..., &this->m_pLocator); this->m_pLocator->ConnectServer(..., &svc)."""
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))

    def build(f):
        this, rcx, rax, svc = (f.add_var(n) for n in ("this", "rcx", "rax", "var_20"))
        a = f.start
        return [cs.call(a, imp(sample, "CoCreateInstance"), [g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0), cs.const(1),
                                                            g(sample, cs.IID_IWBEMLOCATOR),
                                                            cs.add(cs.var(this), cs.const(0x10))]),
                cs.set_var(a + 8, rcx, cs.load_struct(cs.var(this), 0x10)),
                cs.set_var(a + 0xc, rax, cs.load(cs.var(rcx))),
                cs.call(a + 0x10, cs.load(cs.add(cs.var(rax), cs.const(0x18))),
                        [cs.var(rcx)] + [cs.const(0)] * 7 + [cs.address_of(svc)])], [
            (sample.iat["CoCreateInstance"], a)]

    function = sample.function("member", build)
    result = run(sample.bv, database)
    assert by_api(result)["IWbemLocator::ConnectServer"].type_name == "IWbemServices"
    assert var_types(function) == {"pWbemServices": "IWbemServices*"}


def test_methods_on_a_member_typed_by_the_structure(database):
    """``this->m_pLocator->ConnectServer`` in another function: the MLIL expression type tells the interface."""
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR))

    def build(f):
        this, rcx, rax, svc = (f.add_var(n) for n in ("this", "rcx", "rax", "var_20"))
        a = f.start
        member = cs.load_struct(cs.var(this), 0x10)
        member.expr_type = bn.Type("pointer", "IWbemLocator*")
        return [cs.set_var(a, rcx, member),
                cs.set_var(a + 4, rax, cs.load(cs.var(rcx))),
                cs.call(a + 8, cs.load(cs.add(cs.var(rax), cs.const(0x18))),
                        [cs.var(rcx)] + [cs.const(0)] * 7 + [cs.address_of(svc)])], []

    function = sample.function("connect", build)
    result = run(sample.bv, database, functions=[function])
    assert [c.call.spec.name for c in result.calls] == ["IWbemLocator::ConnectServer"]
    assert var_types(function) == {"pWbemServices": "IWbemServices*"}


def test_the_vtable_expression_type_is_a_hint_too(database):
    sample = Sample()

    def build(f):
        obj, vtable, svc = f.add_var("obj"), f.add_var("vtbl"), f.add_var("var_20")
        a = f.start
        loaded = cs.load(cs.var(obj))
        loaded.expr_type = bn.Type("pointer", "IWbemLocatorVtbl*")
        return [cs.set_var(a, vtable, loaded),
                cs.call(a + 8, cs.load(cs.add(cs.var(vtable), cs.const(0x18))),
                        [cs.var(obj)] + [cs.const(0)] * 7 + [cs.address_of(svc)])], []

    function = sample.function("f", build)
    assert [c.call.spec.name for c in run(sample.bv, database, functions=[function]).calls] == [
        "IWbemLocator::ConnectServer"]


def connect_through(f, obj, setup):
    """``setup``; ``vt = *obj; vt->ConnectServer(obj, ..., &svc)``."""
    vtable, svc = f.add_var("vtbl"), f.add_var("var_20")
    a = f.start
    return setup + [cs.set_var(a + 4, vtable, cs.load(cs.var(obj))),
                    cs.call(a + 8, cs.load(cs.add(cs.var(vtable), cs.const(0x18))),
                            [cs.var(obj)] + [cs.const(0)] * 7 + [cs.address_of(svc)])]


@pytest.mark.parametrize("value", ["computed", "member"])
def test_the_type_of_the_register_holding_the_object_is_a_hint(database, value):
    """``rcx = rax + 8`` (an adjusted this pointer) or ``rcx = this->m_p``, with rcx typed IWbemLocator*."""
    sample = Sample()

    def build(f):
        other = f.add_var("rax")
        obj = f.add_var("rcx", bn.Type("pointer", "IWbemLocator*"))
        source = cs.add(cs.var(other), cs.const(8)) if value == "computed" else cs.load_struct(cs.var(other), 0x10)
        return connect_through(f, obj, [cs.set_var(f.start, obj, source)]), []

    function = sample.function("f", build)
    assert [c.call.spec.name for c in run(sample.bv, database, functions=[function]).calls] == [
        "IWbemLocator::ConnectServer"]


def test_expr_type_that_raises_is_ignored():
    class Broken:
        @property
        def expr_type(self):
            raise RuntimeError("no type")

    assert adapter._expr_type(Broken()) is None and adapter._expr_type(None) is None


def test_object_keys(database):
    sample = Sample()
    function = sample.function("f", lambda f: ([], []))
    analysis = adapter._Analysis(sample.bv, function, {})
    this = function.add_var("this")
    assert analysis.object_key(cs.load(cs.const_ptr(GLOBAL)), None) == adapter._GlobalSlot(GLOBAL)
    assert analysis.object_key(cs.load(cs.add(cs.const_ptr(GLOBAL), cs.const(8))), None) == adapter._GlobalSlot(
        GLOBAL + 8)
    assert analysis.object_key(cs.load(cs.add(cs.const(8), cs.var(this))), None) == adapter._FieldSlot(this, 8)
    assert analysis.object_key(cs.load_struct(cs.var(this), 0x18), None) == adapter._FieldSlot(this, 0x18)
    assert analysis.object_key(cs.var(this), None) == this
    assert analysis.object_key(cs.const(5), None) is None
    assert analysis.object_key(cs.load(cs.add(cs.var(this), cs.var(this))), None) is None  # no constant offset
    assert analysis.object_key(cs.load(cs.load(cs.const(4))), None) is None  # a load of a load: unknown holder


# --------------------------------------------------------------------------- interfaces returned as values (issue 3)


def test_an_interface_returned_as_the_value(database):
    """``rax = SHCreateMemStream(p, n); rax->Clone(rax, &copy)``: rax is an IStream*, and so is the clone."""
    sample = Sample(imports=("SHCreateMemStream",))

    def build(f):
        rax, rcx, copy = f.add_var("rax"), f.add_var("rcx"), f.add_var("var_10")
        a = f.start
        return [cs.call(a, imp(sample, "SHCreateMemStream"), [cs.const(0), cs.const(0)], output=[rax]),
                cs.set_var(a + 8, rcx, cs.load(cs.var(rax))),
                cs.call(a + 0x10, cs.load(cs.add(cs.var(rcx), cs.const(0x68))), [cs.var(rax), cs.address_of(copy)])], [
            (sample.iat["SHCreateMemStream"], a)]

    function = sample.function("stream", build)
    result = run(sample.bv, database)
    calls = by_api(result)
    assert calls["SHCreateMemStream"].type_name == "IStream" and calls["SHCreateMemStream"].variable == "pStream"
    assert calls["IStream::Clone"].variable == "pStream_2"
    assert var_types(function) == {"pStream": "IStream*", "pStream_2": "IStream*"}
    assert function.comments[function.start] == f"{COMMENT_PREFIX} SHCreateMemStream() -> IStream*"


def test_a_returned_interface_that_is_not_stored(database):
    sample = Sample(imports=("SHCreateMemStream",))
    sample.function("drop", lambda f: ([cs.call(f.start, imp(sample, "SHCreateMemStream"), [cs.const(0)])],
                                       [(sample.iat["SHCreateMemStream"], f.start)]))
    applied = run(sample.bv, database).calls[0]
    assert applied.note == "the returned IStream* is not stored in a variable; not typed"
    assert applied.call.interface == "IStream" and applied.call.outputs == ()


def test_a_plain_guid_api_names_its_folder_id(database):
    """SHGetKnownFolderPath(&FOLDERID_Desktop, 0, 0, &path): a FOLDERID is a plain GUID argument."""
    sample = Sample(guids=(FOLDERID_DESKTOP,), imports=("SHGetKnownFolderPath",))

    def build(f):
        path = f.add_var("var_8")
        return [cs.call(f.start, imp(sample, "SHGetKnownFolderPath"), [g(sample, FOLDERID_DESKTOP), cs.const(0),
                                                                       cs.const(0), cs.address_of(path)]),
                cs.call(f.start + 8, imp(sample, "SHGetKnownFolderPath"), [cs.var(f.add_var("rcx")), cs.const(0),
                                                                           cs.const(0), cs.address_of(path)])], [
            (sample.iat["SHGetKnownFolderPath"], f.start)]

    function = sample.function("folders", build)
    result = run(sample.bv, database)
    assert [c.call.site.address for c in result.calls] == [function.start]  # the unreadable one is left out
    assert function.comments == {function.start: f"{COMMENT_PREFIX} SHGetKnownFolderPath(FOLDERID_Desktop)"}
    assert sample.bv.user_symbols[sample.guid_at[FOLDERID_DESKTOP]].name == "FOLDERID_Desktop"
    assert function.user_vars == {}


# --------------------------------------------------------------------------- IID_NULL (issue 6)


def test_iid_null_arguments_are_named(database):
    """IDispatch::Invoke(This, dispid, IID_NULL, ...) on a variable typed IDispatch*."""
    sample = Sample()
    zeros = RDATA + 0x400  # sixteen zero bytes

    def build(f):
        disp = f.add_var("pDisp", bn.Type("pointer", "IDispatch*"))
        rax = f.add_var("rax")
        a = f.start
        return [cs.set_var(a, rax, cs.load(cs.var(disp))),
                cs.call(a + 8, cs.load(cs.add(cs.var(rax), cs.const(0x30))),
                        [cs.var(disp), cs.const(1), cs.const_ptr(zeros)] + [cs.const(0)] * 6),
                cs.call(a + 0x10, cs.load(cs.add(cs.var(rax), cs.const(0x28))),
                        [cs.var(disp), cs.const_ptr(zeros)] + [cs.const(0)] * 4)], []

    function = sample.function("late_bound", build)
    result = run(sample.bv, database, functions=[function])
    assert function.comments[function.start + 8] == f"{COMMENT_PREFIX} IDispatch::Invoke(IID_NULL)"
    assert function.comments[function.start + 0x10] == f"{COMMENT_PREFIX} IDispatch::GetIDsOfNames(IID_NULL)"
    assert function.tags[0][2] == "IDispatch::Invoke(IID_NULL)"
    assert zeros not in sample.bv.user_symbols and result.annotations == []


# --------------------------------------------------------------------------- renameVariables (issue 9)


def test_rename_variables_off_keeps_every_variable_name(database):
    sample = Sample(guids=(cs.IID_IWBEMLOCATOR, cs.IID_IDISPATCH, cs.CLSID_SHELLLINK),
                    imports=("CoCreateInstance", "CoCreateInstanceEx"))

    def build(f):
        d1, d2, d3, d4 = (f.add_var(n, stack=o) for n, o in (("var_48", -0x48), ("var_44", -0x44), ("var_42", -0x42),
                                                               ("var_40", -0x40)))
        out, mqi = f.add_var("var_18", stack=-0x18), f.add_var("var_80", stack=-0x80)
        a = f.start
        data4 = int.from_bytes(cs.CLSID_WBEMLOCATOR.data4, "little")
        return [cs.set_var(a, d1, cs.const(cs.CLSID_WBEMLOCATOR.data1), 4),
                cs.set_var(a + 4, d2, cs.const(cs.CLSID_WBEMLOCATOR.data2), 2),
                cs.set_var(a + 8, d3, cs.const(cs.CLSID_WBEMLOCATOR.data3), 2),
                cs.set_var(a + 12, d4, cs.const(data4), 8),
                cs.call(a + 0x20, imp(sample, "CoCreateInstance"),
                        [cs.address_of(d1), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                         cs.address_of(out)]),
                cs.set_var(a + 0x28, mqi, g(sample, cs.IID_IDISPATCH)),
                cs.call(a + 0x30, imp(sample, "CoCreateInstanceEx"),
                        [g(sample, cs.CLSID_SHELLLINK), cs.const(0), cs.const(4), cs.const(0), cs.const(1),
                         cs.address_of(mqi)])], [(sample.iat["CoCreateInstance"], a + 0x20)]

    function = sample.function("f", build)
    run(sample.bv, database, rename_variables=False)
    assert var_types(function) == {"var_48": "CLSID", "var_18": "IWbemLocator*", "var_80": "MULTI_QI[1]"}
    renamed = Sample(guids=sample.guid_at, imports=("CoCreateInstance", "CoCreateInstanceEx"))
    again = renamed.function("f", build)
    run(renamed.bv, database)
    assert var_types(again) == {"clsid_WbemLocator": "CLSID", "pWbemLocator": "IWbemLocator*", "mqi": "MULTI_QI[1]"}


def wrapper_sample(fixed_iid):
    """``CreateObject(rclsid, riid, ppv)`` forwards to CoCreateInstance; with ``fixed_iid`` the IID is a constant
    inside it: ``CreateLocator(ppv)``."""
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    if fixed_iid:
        def wrapper(f, ppv):
            return [cs.call(f.start, imp(sample, "CoCreateInstance"), [g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0),
                                                                      cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                                                                      cs.var(ppv)])], [
                (sample.iat["CoCreateInstance"], f.start)]
        helper = sample.function("CreateLocator", wrapper, params=("arg1",))
        arguments = []
    else:
        def wrapper(f, rclsid, riid, ppv):
            return [cs.call(f.start, imp(sample, "CoCreateInstance"), [cs.var(rclsid), cs.const(0), cs.const(1),
                                                                      cs.var(riid), cs.var(ppv)])], [
                (sample.iat["CoCreateInstance"], f.start)]
        helper = sample.function("CreateObject", wrapper, params=("arg1", "arg2", "arg3"))
        arguments = [g(sample, cs.CLSID_WBEMLOCATOR), g(sample, cs.IID_IWBEMLOCATOR)]

    def caller(f):
        out = f.add_var("var_18")
        return [cs.call(f.start + 4, cs.const_ptr(helper.start), arguments + [cs.address_of(out)])], [
            (helper.start, f.start + 4)]

    user = sample.function("main", caller)
    return sample, helper, user


def test_wrapper_parameters_keep_their_names_when_renaming_is_off(database):
    sample, helper, _user = wrapper_sample(fixed_iid=False)
    run(sample.bv, database, rename_variables=False)
    assert var_types(helper) == {"arg1": "REFCLSID", "arg2": "REFIID", "arg3": "void**"}


# --------------------------------------------------------------------------- wrappers with a fixed IID (issue 12)


def test_a_wrapper_with_a_fixed_iid_gets_a_typed_out_parameter(database):
    sample, helper, user = wrapper_sample(fixed_iid=True)
    result = run(sample.bv, database)
    assert by_api(result)["CreateLocator"].call.spec.out_interface == "IWbemLocator"
    assert var_types(helper) == {"ppWbemLocator": "IWbemLocator**"}
    assert var_types(user) == {"pWbemLocator": "IWbemLocator*"}
    assert result.summary.wrapper_parameters == 1


def test_a_wrapper_with_an_interface_outside_the_catalog_falls_back_to_void(database):
    types = adapter.TypeManager(bn.BinaryView(b"", windows=False))
    spec = adapter.ApiSpec("Make", out=0, out_interface="INotInTheCatalog")
    assert adapter._wrapper_out_type(spec, types) == ("void**", "ppv")
    assert adapter._wrapper_out_type(adapter.ApiSpec("Make", out=0), types) == ("void**", "ppv")


# --------------------------------------------------------------------------- GetProcAddress globals in one function (11)


def get_proc_address_sample():
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("GetProcAddress",),
                    strings=(("CoCreateInstance", False),))
    pointer = DATA + 0x20

    def init(f):
        rax = f.add_var("rax")
        return [cs.call(f.start, imp(sample, "GetProcAddress"), [cs.const(0), cs.const_ptr(sample.string_at[
            "CoCreateInstance"])], output=[rax]),
                cs.store(f.start + 8, cs.const_ptr(pointer), cs.var(rax))], [
            (sample.iat["GetProcAddress"], f.start), (pointer, f.start + 8)]

    def use(f):
        out, rax = f.add_var("var_18"), f.add_var("rax")
        return [cs.set_var(f.start, rax, cs.load(cs.const_ptr(pointer))),
                cs.call(f.start + 4, cs.var(rax), [g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0), cs.const(1),
                                                   g(sample, cs.IID_IWBEMLOCATOR), cs.address_of(out)])], [
            (pointer, f.start)]

    sample.function("init", init)
    return sample, sample.function("use", use), pointer


def test_get_proc_address_globals_in_a_function_scope_run(database):
    sample, user, pointer = get_proc_address_sample()
    assert adapter.called_globals(sample.bv, [user], {}) == {pointer}
    result = run(sample.bv, database, functions=[user])
    assert [c.call.spec.name for c in result.calls] == ["CoCreateInstance"]
    assert result.targets.get("CoCreateInstance") == 1
    assert var_types(user) == {"pWbemLocator": "IWbemLocator*"}


def test_called_globals_skips_known_targets_and_direct_calls(database):
    sample, user, pointer = get_proc_address_sample()
    assert adapter.called_globals(sample.bv, [user], {pointer: "CoCreateInstance"}) == set()
    direct = sample.function("direct", lambda f: ([cs.call(f.start, cs.const_ptr(0x1234), [])], []))
    assert adapter.called_globals(sample.bv, [direct], {}) == set()


def test_no_resolver_means_no_dynamic_targets(database):
    sample, user, _pointer = get_proc_address_sample()
    del sample.bv.auto_symbols[0]  # GetProcAddress is not imported
    assert run(sample.bv, database, functions=[user]).calls == []


def test_define_interfaces_imports_library_types_inside_its_undo_group():
    bv = cs.build_view(library_types=("IWbemLocator",))
    seen = []
    real = bv.import_library_type

    def import_library_type(name, lib=None):
        seen.append((str(name), bv.open_undo))
        return real(name, lib)

    bv.import_library_type = import_library_type
    defined, present, failed = adapter.define_interfaces(bv, ["IWbemLocator"])
    assert present == ["IWbemLocator"] and not failed and bv.imported_types == ["IWbemLocator"]
    assert seen and all(state == "transaction" for _name, state in seen)  # one undo step, the import included
    assert bv.undo_groups == 1
