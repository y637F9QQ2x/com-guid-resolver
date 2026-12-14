"""bn_adapter data flow: interface method chains, GUIDs on the stack, ProgIDs, MULTI_QI, dynamic imports, wrappers,
GUID text, COM server exports, conflicts, cancellation, stale annotations and removal."""

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.comcalls import QUERY_INTERFACE
from com_guid.core.database import load_bundled
from com_guid.core.guid import GUID
from com_guid.core.naming import COMMENT_PREFIX

BASE = 0x180000000
TEXT = BASE + 0x1000
RDATA = BASE + 0x4000
IDATA = BASE + 0x6000
DATA = BASE + 0x7000
SIZE = 0x8000

CLSID_CMSTPLUA = GUID.from_string("{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")
IID_ICMLUAUTIL = GUID.from_string("{6EDD6D74-C007-4E75-B76A-E5740995E24C}")
CLSID_WSHSHELL = GUID.from_string("{72C24DD5-D70A-438B-8A42-98424B88AFB8}")
FMTID_SUMMARY = GUID.from_string("{F29F85E0-4FF9-1068-AB91-08002B27B3D9}")  # PKEY_Title is (this, 2)


@pytest.fixture(scope="module")
def database():
    return load_bundled()


class Sample:
    """A view with GUIDs and strings in .rdata, imports in .idata and functions built by each test."""

    def __init__(self, guids=(), imports=(), strings=(), arch="x86_64", windows=True):
        self.bv = bn.BinaryView(bytes(SIZE), start=BASE, arch=arch, windows=windows, segments=[
            bn.Segment(BASE, TEXT, bn.SegmentFlag.SegmentReadable),
            bn.Segment(TEXT, RDATA, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable),
            bn.Segment(RDATA, IDATA, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentContainsData),
            bn.Segment(IDATA, DATA, bn.SegmentFlag.SegmentReadable),
            bn.Segment(DATA, BASE + SIZE, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable)])
        self.guid_at = {}
        cursor = RDATA
        for guid in guids:
            self.bv.write_bytes(cursor, guid.to_bytes())
            self.guid_at[guid] = cursor
            cursor += 0x10
        self.string_at = {}
        cursor = RDATA + 0x800
        for text, wide in strings:
            self.bv.add_string(cursor, text, wide=wide)
            self.string_at[text] = cursor
            cursor += 0x100
        self.iat = {}
        for number, name in enumerate(imports):
            address = IDATA + 8 * number
            self.bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, address, name)
            self.iat[name] = address
        self.next_function = TEXT

    def function(self, name, build, *, size=0x100, params=()):
        function = self.bv.add_function(self.next_function, self.next_function + size, name=name)
        self.next_function += size
        parameters = [function.add_param(p) for p in params]
        instructions, refs = build(function, *parameters)
        function.set_instructions(instructions)
        for target, address in refs:
            self.bv.add_code_ref(target, function, address)
        return function


def g(sample, guid):
    return cs.const_ptr(sample.guid_at[guid])


def imp(sample, name):
    return cs.imported(sample.iat[name])


def var_types(function):
    return {name: t.text for t, name in function.user_vars.values()}


def run(bv, database, **options):
    return adapter.run(bv, database, adapter.RunOptions(**options))


# --------------------------------------------------------------------------- interface method chains


def wmi_sample():
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))

    def build(f):
        loc, svc, enum, obj, ret = (f.add_var(n) for n in ("var_18", "var_20", "var_28", "var_30", "var_34"))
        rcx, rax, rdx, r8, r9, r10 = (f.add_var(n) for n in ("rcx", "rax", "rdx", "r8", "r9", "r10"))
        a = f.start
        code = [
            cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                    [g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                     cs.address_of(loc)]),
            cs.set_var(a + 0x18, rcx, cs.var(loc)),
            cs.set_var(a + 0x1c, rax, cs.load(cs.var(rcx))),
            cs.call(a + 0x20, cs.load(cs.add(cs.var(rax), cs.const(0x18))),  # IWbemLocator::ConnectServer
                    [cs.var(rcx)] + [cs.const(0)] * 7 + [cs.address_of(svc)]),
            cs.set_var(a + 0x28, rdx, cs.var(svc)),
            cs.set_var(a + 0x2c, r8, cs.load(cs.var(rdx))),
            cs.call(a + 0x30, cs.load(cs.add(cs.var(r8), cs.const(0xA0))),  # IWbemServices::ExecQuery
                    [cs.var(rdx), cs.const(0), cs.const(0), cs.const(0x30), cs.const(0), cs.address_of(enum)]),
            cs.set_var(a + 0x38, r9, cs.var(enum)),
            cs.set_var(a + 0x3c, r10, cs.load(cs.var(r9))),
            cs.call(a + 0x40, cs.load(cs.add(cs.var(r10), cs.const(0x20))),  # IEnumWbemClassObject::Next
                    [cs.var(r9), cs.const(-1), cs.const(1), cs.address_of(obj), cs.address_of(ret)]),
            cs.call(a + 0x48, cs.load(cs.add(cs.var(r10), cs.const(0x10))), [cs.var(r9)]),  # Release
        ]
        return code, [(sample.iat["CoCreateInstance"], a + 0x10)]

    function = sample.function("wmi", build)
    return sample, function


def test_method_calls_are_followed_along_the_chain(database):
    sample, function = wmi_sample()
    result = run(sample.bv, database)
    types = var_types(function)
    assert types == {"pWbemLocator": "IWbemLocator*", "pWbemServices": "IWbemServices*",
                     "pEnumWbemClassObject": "IEnumWbemClassObject*", "pWbemClassObject": "IWbemClassObject*"}
    comments = function.comments
    a = function.start
    assert comments[a + 0x20] == f"{COMMENT_PREFIX} IWbemLocator::ConnectServer() -> IWbemServices*"
    assert comments[a + 0x30] == f"{COMMENT_PREFIX} IWbemServices::ExecQuery() -> IEnumWbemClassObject*"
    assert comments[a + 0x40] == f"{COMMENT_PREFIX} IEnumWbemClassObject::Next() -> IWbemClassObject*"
    assert a + 0x48 not in comments  # Release: nothing to resolve, no noise
    assert {"IEnumWbemClassObject", "IWbemClassObject"} <= set(sample.bv.user_types)
    apis = [c.call.spec.name for c in result.calls]
    assert apis == ["CoCreateInstance", "IWbemLocator::ConnectServer", "IWbemServices::ExecQuery",
                    "IEnumWbemClassObject::Next"]
    tags = [(address, kind) for address, kind, _data in function.tags]
    assert tags == [(a + 0x10, adapter.TAG_TYPE), (a + 0x20, adapter.TAG_TYPE), (a + 0x30, adapter.TAG_TYPE),
                    (a + 0x40, adapter.TAG_TYPE)]
    assert result.summary.calls_tagged == 4


def test_method_following_can_be_switched_off(database):
    sample, function = wmi_sample()
    result = run(sample.bv, database, follow_methods=False, tag_calls=False)
    assert [c.call.spec.name for c in result.calls] == ["CoCreateInstance"]
    assert function.tags == [] and adapter.TAG_TYPE not in sample.bv.tag_types


def test_several_out_parameters_are_labelled_with_their_names(database):
    sample = Sample()

    def build(f):
        svc = f.add_var("pServices", bn.Type("pointer", "IWbemServices*"))
        obj, result, rax = f.add_var("var_40"), f.add_var("var_48"), f.add_var("rax")
        a = f.start
        return [cs.set_var(a, rax, cs.load(cs.var(svc))),
                cs.call(a + 8, cs.load_struct(cs.var(rax), 0x30), [cs.var(svc), cs.const(0), cs.const(0), cs.const(0),
                                                                  cs.address_of(obj), cs.address_of(result)])], []

    function = sample.function("two", build)
    adapter.run(sample.bv, database, adapter.RunOptions(), functions=[function])
    assert function.comments[function.start + 8] == (f"{COMMENT_PREFIX} IWbemServices::GetObject() -> ppObject: "
                                                     "IWbemClassObject*, ppCallResult: IWbemCallResult*")


def test_typed_variables_resolve_methods_without_a_creation_call(database):
    """A pointer typed earlier (by the user or a previous run) is enough: its type names the interface."""
    sample = Sample()

    def build(f):
        svc = f.add_var("pServices", bn.Type("pointer", "IWbemServices*"))
        out = f.add_var("var_40")
        rax = f.add_var("rax")
        a = f.start
        return [cs.set_var(a, rax, cs.load(cs.var(svc))),
                cs.call(a + 8, cs.load_struct(cs.var(rax), 0x30), [cs.var(svc), cs.const(0), cs.const(0), cs.const(0),
                                                                  cs.address_of(out), cs.const(0)])], []

    function = sample.function("typed", build)
    found = adapter.call_sites(sample.bv, function, {})
    assert [f.site.api for f in found] == ["IWbemServices::GetObject"]
    calls, _owners = adapter.resolve_calls(sample.bv, database, [function], {})
    assert calls[0].interface == "IWbemClassObject"


def test_vtable_variable_type_names_the_interface(database):
    sample = Sample()

    def build(f):
        vtbl = f.add_var("vtable", bn.Type("pointer", "struct IWbemLocatorVtbl*"))
        this, out = f.add_var("this"), f.add_var("var_8")
        return [cs.call(f.start, cs.load_struct(cs.var(vtbl), 0x18), [cs.var(this)] + [cs.const(0)] * 7 +
                        [cs.address_of(out)])], []

    function = sample.function("vtbl", build)
    calls, _owners = adapter.resolve_calls(sample.bv, database, [function], {})
    assert calls[0].spec.name == "IWbemLocator::ConnectServer" and calls[0].interface == "IWbemServices"


def test_query_interface_requires_the_same_object(database):
    sample = Sample(guids=(cs.IID_IDISPATCH,))

    def build(f):
        obj, other, out, rax = f.add_var("obj"), f.add_var("other"), f.add_var("out"), f.add_var("rax")
        a = f.start
        return [cs.set_var(a, rax, cs.load(cs.var(obj))),
                cs.call(a + 8, cs.load(cs.var(rax)), [cs.var(obj), g(sample, cs.IID_IDISPATCH), cs.address_of(out)]),
                cs.call(a + 0x10, cs.load(cs.var(rax)), [cs.var(other), g(sample, cs.IID_IDISPATCH),
                                                        cs.address_of(out)])], []

    function = sample.function("qi", build)
    assert [(f.site.address, f.site.api) for f in adapter.call_sites(sample.bv, function, {})] == [
        (function.start + 8, QUERY_INTERFACE)]


def test_query_interface_with_an_unknown_but_plausible_iid(database):
    sample = Sample(guids=(IID_ICMLUAUTIL, cs.UNKNOWN_IID))

    def build(f):
        obj, out = f.add_var("obj"), f.add_var("out")
        return [cs.call(f.start, cs.load(cs.load(cs.var(obj))), [cs.var(obj), g(sample, cs.UNKNOWN_IID),
                                                                cs.address_of(out)])], []

    function = sample.function("qi", build)
    result = adapter.run(sample.bv, database, adapter.RunOptions(), functions=[function])
    call = result.calls[0].call
    assert call.iid.info is None and call.interface is None
    assert var_types(function) == {"pUnknown": "IUnknown*"}
    assert sample.bv.user_symbols[sample.guid_at[cs.UNKNOWN_IID]].name == "IID_FEDCBA98_7654_4321_8FED_CBA987654321"


# --------------------------------------------------------------------------- GUIDs on the stack


def stack_sample(builder, imports=("CoCreateInstance",), guids=(cs.IID_IWBEMLOCATOR,), strings=()):
    sample = Sample(guids=guids, imports=imports, strings=strings)
    function = sample.function("f", lambda f: builder(sample, f))
    return sample, function


def test_guid_built_from_immediate_stores(database):
    def build(sample, f):
        d1, d2, d3, d4 = (f.add_var(n, stack=o) for n, o in (("var_48", -0x48), ("var_44", -0x44), ("var_42", -0x42),
                                                               ("var_40", -0x40)))
        out = f.add_var("var_18", stack=-0x18)
        a = f.start
        data4 = int.from_bytes(cs.CLSID_WBEMLOCATOR.data4, "little")
        return [cs.set_var(a, d1, cs.const(cs.CLSID_WBEMLOCATOR.data1), 4),
                cs.set_var(a + 4, d2, cs.const(cs.CLSID_WBEMLOCATOR.data2), 2),
                cs.set_var(a + 8, d3, cs.const(cs.CLSID_WBEMLOCATOR.data3), 2),
                cs.set_var(a + 12, d4, cs.const(data4), 8),
                cs.call(a + 0x20, imp(sample, "CoCreateInstance"),
                        [cs.address_of(d1), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                         cs.address_of(out)])], [(sample.iat["CoCreateInstance"], a + 0x20)]

    sample, function = stack_sample(build)
    result = run(sample.bv, database)
    call = result.calls[0].call
    assert call.clsid.guid == cs.CLSID_WBEMLOCATOR and call.clsid.info.symbol == "CLSID_WbemLocator"
    assert call.clsid.local is not None and call.clsid.address is None
    assert var_types(function) == {"clsid_WbemLocator": "CLSID", "pWbemLocator": "IWbemLocator*"}
    assert function.comments[function.start + 0x20].startswith(
        f"{COMMENT_PREFIX} CoCreateInstance(CLSID_WbemLocator, IID_IWbemLocator)")
    assert result.summary.guid_variables == 1
    again = run(sample.bv, database).summary  # a re-run finds the GUID variable already typed and named
    assert again.guid_variables == 0 and again.variables_typed == 0 and again.unchanged >= 2


def test_guid_copied_from_a_global_through_a_register(database):
    def build(sample, f):
        local, out, xmm0 = f.add_var("var_38", stack=-0x38), f.add_var("var_18", stack=-0x18), f.add_var("xmm0")
        a = f.start
        return [cs.set_var(a, xmm0, cs.load(g(sample, cs.CLSID_WBEMLOCATOR)), 16),
                cs.set_var(a + 8, local, cs.var(xmm0), 16),
                cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                        [cs.address_of(local), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                         cs.address_of(out)])], [(sample.iat["CoCreateInstance"], a + 0x10)]

    sample, _function = stack_sample(build, guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR))
    call = run(sample.bv, database).calls[0].call
    assert call.clsid.info.symbol == "CLSID_WbemLocator"


def test_a_call_with_the_address_clobbers_the_local(database):
    def build(sample, f):
        local, out = f.add_var("var_38", stack=-0x38), f.add_var("var_18", stack=-0x18)
        a = f.start
        return [cs.set_var(a, local, cs.load(g(sample, cs.CLSID_WBEMLOCATOR)), 16),
                cs.call(a + 4, cs.const_ptr(TEXT + 0x800), [cs.address_of(local)]),  # unknown callee may write it
                cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                        [cs.address_of(local), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                         cs.address_of(out)])], [(sample.iat["CoCreateInstance"], a + 0x10)]

    sample, _function = stack_sample(build, guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR))
    call = run(sample.bv, database).calls[0].call
    assert call.clsid.guid is None


def test_writes_in_a_dominating_block_count_and_others_do_not(database):
    def build(sample, f):
        local, out = f.add_var("var_38", stack=-0x38), f.add_var("var_18", stack=-0x18)
        a = f.start
        return [cs.set_var(a, local, cs.load(g(sample, cs.CLSID_WBEMLOCATOR)), 16),  # block 0 (entry)
                cs.set_var(a + 4, local, cs.const(0), 16),  # block 1: a branch that does not dominate the call
                cs.call(a + 0x10, imp(sample, "CoCreateInstance"),  # block 2, dominated by block 0
                        [cs.address_of(local), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                         cs.address_of(out)])], [(sample.iat["CoCreateInstance"], a + 0x10)]

    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    function = sample.bv.add_function(TEXT, TEXT + 0x100, name="branches")
    instructions, refs = build(sample, function)
    function.set_instructions(instructions, blocks=[(0, 1, None), (1, 2, 0), (2, 3, 0)])
    sample.bv.add_code_ref(*refs[0][:1], function, refs[0][1])
    call = run(sample.bv, database).calls[0].call
    assert call.clsid.info.symbol == "CLSID_WbemLocator"


def test_memcpy_into_the_local(database):
    def build(sample, f):
        local, out = f.add_var("var_38", stack=-0x38), f.add_var("var_18", stack=-0x18)
        a = f.start
        return [cs.call(a, cs.const_ptr(TEXT + 0x900), [cs.address_of(local), g(sample, cs.CLSID_WBEMLOCATOR),
                                                       cs.const(16)]),
                cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                        [cs.address_of(local), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                         cs.address_of(out)])], [(sample.iat["CoCreateInstance"], a + 0x10)]

    sample, _function = stack_sample(build, guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR))
    sample.bv.add_auto_symbol(bn.SymbolType.FunctionSymbol, TEXT + 0x900, "memcpy")
    call = run(sample.bv, database).calls[0].call
    assert call.clsid.info.symbol == "CLSID_WbemLocator"


def test_progid_late_binding(database):
    def build(sample, f):
        clsid, out = f.add_var("var_58", stack=-0x58), f.add_var("var_60", stack=-0x60)
        a = f.start
        return [cs.call(a, imp(sample, "CLSIDFromProgID"), [cs.const_ptr(sample.string_at["WScript.Shell"]),
                                                            cs.address_of(clsid)]),
                cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                        [cs.address_of(clsid), cs.const(0), cs.const(1), g(sample, cs.IID_IDISPATCH),
                         cs.address_of(out)])], [(sample.iat["CLSIDFromProgID"], a), (sample.iat["CoCreateInstance"],
                                                                                      a + 0x10)]

    sample, function = stack_sample(build, imports=("CLSIDFromProgID", "CoCreateInstance"),
                                    guids=(cs.IID_IDISPATCH,), strings=(("WScript.Shell", True),))
    result = run(sample.bv, database)
    by_api = {c.call.spec.name: c.call for c in result.calls}
    create = by_api["CoCreateInstance"]
    assert create.clsid.progid == "WScript.Shell" and create.clsid.guid == CLSID_WSHSHELL
    assert create.clsid.info.symbol == "CLSID_WshShell"
    assert by_api["CLSIDFromProgID"].produced.info.symbol == "CLSID_WshShell"
    comments = function.comments
    assert comments[function.start + 0x10] == (f'{COMMENT_PREFIX} CoCreateInstance(ProgID "WScript.Shell" = '
                                               'CLSID_WshShell, IID_IDispatch) -> IDispatch*')
    assert comments[function.start] == (f'{COMMENT_PREFIX} CLSIDFromProgID(ProgID "WScript.Shell" = CLSID_WshShell)'
                                        " -> CLSID_WshShell")
    assert var_types(function) == {"clsid_WshShell": "CLSID", "pDispatch": "IDispatch*"}


def test_unknown_progid_still_names_the_local(database):
    def build(sample, f):
        clsid, out = f.add_var("var_58", stack=-0x58), f.add_var("var_60", stack=-0x60)
        a = f.start
        return [cs.call(a, imp(sample, "CLSIDFromProgID"), [cs.const_ptr(sample.string_at["Evil.Thing.1"]),
                                                            cs.address_of(clsid)]),
                cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                        [cs.address_of(clsid), cs.const(0), cs.const(1), g(sample, cs.IID_IDISPATCH),
                         cs.address_of(out)])], [(sample.iat["CoCreateInstance"], a + 0x10)]

    sample, function = stack_sample(build, imports=("CLSIDFromProgID", "CoCreateInstance"),
                                    guids=(cs.IID_IDISPATCH,), strings=(("Evil.Thing.1", False),))
    result = adapter.run(sample.bv, database, adapter.RunOptions(), functions=[function])
    create = next(c.call for c in result.calls if c.call.spec.name == "CoCreateInstance")
    assert create.clsid.progid == "Evil.Thing.1" and create.clsid.guid is None
    assert "clsid_Evil_Thing_1" in var_types(function)
    assert 'ProgID "Evil.Thing.1" = CLSID unknown' in function.comments[function.start + 0x10]


def test_clsid_from_string_and_elevation_moniker(database):
    moniker = "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"

    def build(sample, f):
        clsid, out, out2 = (f.add_var(n, stack=o) for n, o in (("var_58", -0x58), ("var_60", -0x60),
                                                                ("var_68", -0x68)))
        a = f.start
        return [cs.call(a, imp(sample, "CLSIDFromString"),
                        [cs.const_ptr(sample.string_at["{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"]),
                         cs.address_of(clsid)]),
                cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                        [cs.address_of(clsid), cs.const(0), cs.const(4), g(sample, IID_ICMLUAUTIL),
                         cs.address_of(out)]),
                cs.call(a + 0x20, imp(sample, "CoGetObject"), [cs.const_ptr(sample.string_at[moniker]), cs.const(0),
                                                               g(sample, IID_ICMLUAUTIL), cs.address_of(out2)])], [
            (sample.iat["CoCreateInstance"], a + 0x10)]

    sample, function = stack_sample(build, imports=("CLSIDFromString", "CoCreateInstance", "CoGetObject"),
                                    guids=(IID_ICMLUAUTIL,),
                                    strings=(("{3E5FC7F9-9A51-4367-9063-A120244FBEC7}", True), (moniker, True)))
    result = run(sample.bv, database)
    comments = function.comments
    assert comments[function.start + 0x10] == (f"{COMMENT_PREFIX} CoCreateInstance(CLSID_CMSTPLUA, IID_ICMLuaUtil)"
                                               " -> ICMLuaUtil (typed as IUnknown*)")
    assert comments[function.start + 0x20] == (f'{COMMENT_PREFIX} CoGetObject("{moniker}" = CLSID_CMSTPLUA, '
                                               "IID_ICMLuaUtil) -> ICMLuaUtil (typed as IUnknown*)")
    texts = {s.address: s for s in result.strings}
    assert texts[sample.string_at[moniker]].names[0].symbol == "CLSID_CMSTPLUA"
    assert sample.bv.comments[sample.string_at[moniker]] == f"{COMMENT_PREFIX} CLSID_CMSTPLUA in string"
    assert result.summary.string_comments == 2


def test_strings_with_unknown_guids_are_reported_not_commented(database):
    sample = Sample(strings=(("Software\\Classes\\CLSID\\{12345678-9ABC-4DEF-8123-456789ABCDEF}\\InprocServer32",
                              False),))
    result = run(sample.bv, database)
    assert [(s.guid, s.outcome) for s in result.strings] == [(cs.UNKNOWN_CLSID, "not in the database")]
    assert sample.bv.comments == {}
    assert run(Sample(strings=(("{3E5FC7F9-9A51-4367-9063-A120244FBEC7}", False),)).bv, database,
               scan_strings=False).strings == []


# --------------------------------------------------------------------------- MULTI_QI


def test_multi_qi_iids_are_named_and_the_array_typed(database):
    def build(sample, f):
        first, second = f.add_var("var_80", stack=-0x80), f.add_var("var_68", stack=-0x68)
        a = f.start
        return [cs.set_var(a, first, g(sample, cs.IID_IDISPATCH)),
                cs.set_var(a + 4, second, g(sample, cs.IID_IUNKNOWN)),
                cs.call(a + 0x10, imp(sample, "CoCreateInstanceEx"),
                        [g(sample, cs.CLSID_SHELLLINK), cs.const(0), cs.const(4), cs.const(0), cs.const(2),
                         cs.address_of(first)])], [(sample.iat["CoCreateInstanceEx"], a + 0x10)]

    sample, function = stack_sample(build, imports=("CoCreateInstanceEx",),
                                    guids=(cs.CLSID_SHELLLINK, cs.IID_IDISPATCH, cs.IID_IUNKNOWN))
    result = run(sample.bv, database)
    call = result.calls[0].call
    assert [g_.symbol for g_ in call.multi_qi] == ["IID_IDispatch", "IID_IUnknown"]
    assert function.comments[function.start + 0x10].endswith("-> MULTI_QI[2]: IDispatch, IUnknown")
    assert var_types(function) == {"mqi": "MULTI_QI[2]"}
    assert sample.bv.user_symbols[sample.guid_at[cs.IID_IDISPATCH]].name == "IID_IDispatch"
    assert "MULTI_QI" in sample.bv.user_types or "MULTI_QI" in bn.WINDOWS_PLATFORM_TYPES
    assert result.summary.variables_typed == 1 and result.summary.variables_renamed == 0
    again = run(sample.bv, database).summary  # the array is already MULTI_QI[2] mqi
    assert again.variables_typed == 0 and again.calls_commented == 0 and again.unchanged >= 2


def test_multi_qi_in_a_global_array(database):
    sample = Sample(guids=(cs.CLSID_SHELLLINK, cs.IID_IDISPATCH), imports=("CoCreateInstanceFromApp",))
    array = DATA + 0x100
    sample.bv.write_bytes(array, sample.guid_at[cs.IID_IDISPATCH].to_bytes(8, "little"))

    def build(f):
        return [cs.call(f.start, imp(sample, "CoCreateInstanceFromApp"),
                        [g(sample, cs.CLSID_SHELLLINK), cs.const(0), cs.const(4), cs.const(0), cs.const(1),
                         cs.const_ptr(array)])], [(sample.iat["CoCreateInstanceFromApp"], f.start)]

    sample.function("f", build)
    call = run(sample.bv, database).calls[0].call
    assert [g_.symbol for g_ in call.multi_qi] == ["IID_IDispatch"]


# --------------------------------------------------------------------------- dynamic and ordinal imports


def test_get_proc_address_into_a_local(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("GetProcAddress",),
                    strings=(("CoCreateInstance", False),))

    def build(f):
        rax, out = f.add_var("rax"), f.add_var("var_18")
        a = f.start
        return [cs.call(a, imp(sample, "GetProcAddress"), [cs.const(0x7FF00000),
                                                           cs.const_ptr(sample.string_at["CoCreateInstance"])],
                        output=[rax]),
                cs.call(a + 0x10, cs.var(rax), [g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0), cs.const(1),
                                                g(sample, cs.IID_IWBEMLOCATOR), cs.address_of(out)])], [
            (sample.iat["GetProcAddress"], a)]

    function = sample.function("dynamic", build)
    assert adapter.resolver_targets(sample.bv) == {sample.iat["GetProcAddress"]}
    result = run(sample.bv, database)
    assert [c.call.spec.name for c in result.calls] == ["CoCreateInstance"]
    assert var_types(function) == {"pWbemLocator": "IWbemLocator*"}


def test_get_proc_address_into_a_global(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("GetProcAddress",),
                    strings=(("CoCreateInstance", False),))
    pointer = DATA + 0x20

    def init(f):
        rax = f.add_var("rax")
        a = f.start
        return [cs.call(a, imp(sample, "GetProcAddress"), [cs.const(0), cs.const_ptr(sample.string_at[
            "CoCreateInstance"])], output=[rax]),
                cs.store(a + 8, cs.const_ptr(pointer), cs.var(rax))], [(sample.iat["GetProcAddress"], a)]

    def use(f):
        out = f.add_var("var_18")
        return [cs.call(f.start, cs.load(cs.const_ptr(pointer)), [g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0),
                                                                 cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                                                                 cs.address_of(out)])], [(pointer, f.start)]

    sample.function("init", init)
    user = sample.function("use", use)
    run(sample.bv, database)
    assert var_types(user) == {"pWbemLocator": "IWbemLocator*"}


@pytest.mark.parametrize("name", ["Ordinal_OLEAUT32_162", "oleaut32.dll!Ordinal_162"])
def test_oleaut32_ordinal_imports(database, name):
    sample = Sample(guids=(cs.IID_IMEDIACONTROL,))
    sample.bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, IDATA, name)

    def build(f):
        out = f.add_var("var_8")
        return [cs.call(f.start, cs.imported(IDATA), [g(sample, cs.IID_IMEDIACONTROL), cs.const(1), cs.const(0),
                                                       cs.const(0), cs.address_of(out)])], [(IDATA, f.start)]

    function = sample.function("tl", build)
    assert adapter.import_targets(sample.bv) == {IDATA: "LoadRegTypeLib"}
    run(sample.bv, database)
    assert var_types(function) == {"pTypeLib": "ITypeLib*"}


def test_thunk_chains_are_followed():
    sample = Sample(imports=("CoCreateInstance",))
    first = sample.bv.add_function(TEXT + 0x800, TEXT + 0x808, name="j_1", is_thunk=True)
    second = sample.bv.add_function(TEXT + 0x810, TEXT + 0x818, name="j_2", is_thunk=True)
    sample.bv.add_code_ref(sample.iat["CoCreateInstance"], first, first.start)
    sample.bv.add_code_ref(first.start, second, second.start)
    targets = adapter.import_targets(sample.bv)
    assert targets[first.start] == targets[second.start] == "CoCreateInstance"


# --------------------------------------------------------------------------- wrappers and fields


def test_wrapper_functions_are_resolved_through_their_callers(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))

    def wrapper(f, rclsid, riid, ppv):
        return [cs.call(f.start, imp(sample, "CoCreateInstance"), [cs.var(rclsid), cs.const(0), cs.const(1),
                                                                  cs.var(riid), cs.var(ppv)])], [
            (sample.iat["CoCreateInstance"], f.start)]

    helper = sample.function("CreateObject", wrapper, params=("arg1", "arg2", "arg3"))

    def caller(f):
        out = f.add_var("var_18")
        return [cs.call(f.start + 4, cs.const_ptr(helper.start), [g(sample, cs.CLSID_WBEMLOCATOR),
                                                                  g(sample, cs.IID_IWBEMLOCATOR),
                                                                  cs.address_of(out)])], [(helper.start, f.start + 4)]

    user = sample.function("main", caller)
    result = run(sample.bv, database)
    by_api = {c.call.spec.name: c for c in result.calls}
    assert by_api["CoCreateInstance"].note == "out-pointer is parameter 3 of the function; see its callers"
    assert by_api["CreateObject"].call.spec.wraps == "CoCreateInstance"
    assert user.comments[user.start + 4] == (f"{COMMENT_PREFIX} CreateObject(CLSID_WbemLocator, IID_IWbemLocator) -> "
                                             "IWbemLocator* (wraps CoCreateInstance)")
    assert var_types(user) == {"pWbemLocator": "IWbemLocator*"}
    assert var_types(helper) == {"rclsid": "REFCLSID", "riid": "REFIID", "ppv": "void**"}
    assert result.summary.wrapper_parameters == 3
    again = run(sample.bv, database).summary  # the parameters already have these types and names
    assert again.wrapper_parameters == 0 and again.variables_typed == 0 and again.unchanged >= 4
    assert var_types(helper) == {"rclsid": "REFCLSID", "riid": "REFIID", "ppv": "void**"}
    assert any("CreateObject forwards its parameters" in note for note in result.notes)
    without = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    helper2 = without.function("CreateObject", wrapper, params=("arg1", "arg2", "arg3"))
    without.function("main", lambda f: ([cs.call(f.start, cs.const_ptr(helper2.start), [])], [(helper2.start,
                                                                                              f.start)]))
    assert [c.call.spec.name for c in run(without.bv, database, resolve_wrappers=False).calls] == ["CoCreateInstance"]


def test_field_out_pointers_get_a_comment_and_a_struct_hint(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))

    def build(f):
        this = f.add_var("this", bn.Type("pointer", "struct CWmiClient*"))
        return [cs.call(f.start, imp(sample, "CoCreateInstance"), [
            g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
            cs.add(cs.var(this), cs.const(0x10))])], [(sample.iat["CoCreateInstance"], f.start)]

    function = sample.function("member", build)
    result = run(sample.bv, database)
    note = result.calls[0].note
    assert note == ("out: this+0x10 -> IWbemLocator*; not typed; member +0x10 of CWmiClient could be typed "
                    "IWbemLocator*")
    assert function.comments[function.start].endswith(f"-> IWbemLocator (not typed: {note})")


# --------------------------------------------------------------------------- conflicts and globals


def test_unrelated_interfaces_in_one_variable_leave_it_untyped(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR, cs.CLSID_SHELLLINK, cs.IID_IDISPATCH),
                    imports=("CoCreateInstance",))

    def build(f):
        out = f.add_var("var_18")
        a = f.start
        return [cs.call(a, imp(sample, "CoCreateInstance"), [g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0), cs.const(1),
                                                            g(sample, cs.IID_IWBEMLOCATOR), cs.address_of(out)]),
                cs.call(a + 8, imp(sample, "CoCreateInstance"), [g(sample, cs.CLSID_SHELLLINK), cs.const(0),
                                                                cs.const(1), g(sample, cs.IID_IDISPATCH),
                                                                cs.address_of(out)])], [
            (sample.iat["CoCreateInstance"], a)]

    function = sample.function("reuse", build)
    result = run(sample.bv, database)
    assert function.user_vars == {}
    assert all("conflicting interfaces IWbemLocator / IDispatch" in c.note for c in result.calls)
    assert any("conflicting interfaces" in note for note in result.notes)


def test_derived_interface_wins_for_one_variable(database):
    sample = Sample(guids=(cs.CLSID_SHELLLINK, cs.IID_IUNKNOWN, cs.IID_IDISPATCH), imports=("CoCreateInstance",))

    def build(f):
        out = f.add_var("var_18")
        a = f.start
        return [cs.call(a, imp(sample, "CoCreateInstance"), [g(sample, cs.CLSID_SHELLLINK), cs.const(0), cs.const(1),
                                                            g(sample, cs.IID_IUNKNOWN), cs.address_of(out)]),
                cs.call(a + 8, cs.load(cs.load(cs.var(out))), [cs.var(out), g(sample, cs.IID_IDISPATCH),
                                                              cs.address_of(out)])], [
            (sample.iat["CoCreateInstance"], a)]

    function = sample.function("qi", build)
    result = run(sample.bv, database)
    assert var_types(function) == {"pUnknown": "IDispatch*"}
    assert any("also receives IUnknown" in note for note in result.notes)


@pytest.mark.parametrize("address, note", [
    (DATA + 0x41, "out-pointer constant is not a writable global; not typed"),  # misaligned
    (TEXT + 0x800, "out-pointer constant is not a writable global; not typed"),  # read-only code segment
    (BASE + SIZE + 0x1000, "out-pointer constant is not a writable global; not typed"),  # not mapped
])
def test_global_out_pointers_are_validated(database, address, note):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    sample.function("g", lambda f: ([cs.call(f.start, imp(sample, "CoCreateInstance"), [
        g(sample, cs.CLSID_WBEMLOCATOR), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
        cs.const_ptr(address)])], [(sample.iat["CoCreateInstance"], f.start)]))
    result = run(sample.bv, database)
    assert result.calls[0].note == note and address not in sample.bv.data_vars


# --------------------------------------------------------------------------- COM server exports


def test_dll_get_class_object_export(database):
    server = GUID.from_string("{0BADF00D-1111-4222-8333-444455556666}")
    sample = Sample(guids=(server, cs.IID_ICLASSFACTORY, cs.CLSID_WBEMLOCATOR))

    def build(f, rclsid, riid, ppv):
        a = f.start
        return [cs.call(a, cs.const_ptr(TEXT + 0x900), [cs.var(rclsid), g(sample, server)]),  # IsEqualGUID
                cs.call(a + 8, cs.const_ptr(TEXT + 0x900), [cs.var(riid), g(sample, cs.IID_ICLASSFACTORY)]),
                cs.if_(a + 0x10, cs.cmp_e(cs.load(cs.add(cs.var(rclsid), cs.const(8))),
                                          cs.load(cs.const_ptr(sample.guid_at[cs.CLSID_WBEMLOCATOR] + 8))))], []

    function = sample.function("DllGetClassObject", build, params=("arg1", "arg2", "arg3"))
    sample.bv.add_auto_symbol(bn.SymbolType.FunctionSymbol, function.start, "DllGetClassObject")
    result = run(sample.bv, database)
    comments = function.comments
    assert comments[function.start] == f"{COMMENT_PREFIX} rclsid == CLSID {server} (unknown)"
    assert comments[function.start + 8] == f"{COMMENT_PREFIX} riid == IID_IClassFactory"
    assert comments[function.start + 0x10] == f"{COMMENT_PREFIX} rclsid == CLSID_WbemLocator"
    assert sample.bv.user_symbols[sample.guid_at[server]].name == "CLSID_0BADF00D_1111_4222_8333_444455556666"
    assert function.user_type is not None and "REFCLSID" in function.user_type.text
    assert result.summary.exports_typed == 1


# --------------------------------------------------------------------------- property keys


def test_property_keys_are_named_with_their_pid(database):
    sample = Sample()
    sample.bv.write_bytes(DATA + 0x200, FMTID_SUMMARY.to_bytes() + (2).to_bytes(4, "little"))
    sample.bv.write_bytes(DATA + 0x220, FMTID_SUMMARY.to_bytes() + (0x7777).to_bytes(4, "little"))
    result = run(sample.bv, database, resolve_calls=False)
    names = {a.annotation.address: (a.annotation.symbol, a.annotation.role) for a in result.annotations}
    assert names[DATA + 0x200] == ("PKEY_Title", "PKEY")
    assert sample.bv.data_vars[DATA + 0x200].type.text == "PROPERTYKEY"
    assert DATA + 0x220 not in names or names[DATA + 0x220][1] != "PKEY"
    assert "PROPERTYKEY" in sample.bv.user_types


# --------------------------------------------------------------------------- preview, cancellation, stale, removal


def test_preview_changes_nothing(database):
    sample, function = wmi_sample()
    result = adapter.run(sample.bv, database, adapter.RunOptions(), preview=True)
    assert result.preview and sample.bv.mutations == [] and len(result.calls) == 4
    assert {a.outcome for a in result.annotations} == {"would be typed CLSID and named",
                                                       "would be typed IID and named"}


def test_cancel_during_the_apply_phase_reverts_everything(database, monkeypatch):
    sample, function = wmi_sample()
    state = {"applying": False}
    original = adapter.apply_calls

    def apply_then_cancel(*args, **kwargs):
        state["applying"] = True
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter, "apply_calls", apply_then_cancel)
    monkeypatch.setattr(adapter, "CANCEL_POLL", 1)
    result = adapter.run(sample.bv, database, adapter.RunOptions(), cancelled=lambda: state["applying"])
    assert result.cancelled and sample.bv.reverted == 1
    assert sample.bv.user_symbols == {} and function.user_vars == {} and function.comments == {}
    assert sample.bv.metadata == {}


def test_stale_annotations_are_removed_on_a_whole_view_run(database):
    sample = Sample(guids=(cs.IID_IUNKNOWN, cs.IID_IDISPATCH))
    run(sample.bv, database, resolve_calls=False)
    assert {s.name for s in sample.bv.user_symbols.values()} == {"IID_IUnknown", "IID_IDispatch"}
    sample.bv.write_bytes(sample.guid_at[cs.IID_IDISPATCH], bytes(16))  # the GUID is gone (patched, rebased...)
    result = run(sample.bv, database, resolve_calls=False)
    assert {s.name for s in sample.bv.user_symbols.values()} == {"IID_IUnknown"}
    assert result.summary.stale_removed == 1 and sample.guid_at[cs.IID_IDISPATCH] not in sample.bv.data_vars


def test_remove_annotations(database):
    sample, function = wmi_sample()
    sample.bv.comments[sample.guid_at[cs.IID_IWBEMLOCATOR]] = "my note"
    run(sample.bv, database, comment_guids=True)
    assert function.user_vars and function.comments and function.tags
    removed = adapter.remove_annotations(sample.bv)
    assert removed.symbols == 2 and removed.data_variables == 2 and removed.variables == 4 and removed.tags == 1
    assert sample.bv.user_symbols == {} and function.user_vars == {}
    assert all(not c for c in function.comments.values())
    assert sample.bv.comments[sample.guid_at[cs.IID_IWBEMLOCATOR]] == "my note"
    assert function.tags == [] and sample.bv.metadata == {}
    assert "removed 2 symbol(s)" in removed.as_text()
    assert adapter.remove_annotations(sample.bv).symbols == 0  # nothing left


def test_call_site_limit_returns_unique_calls(database, monkeypatch):
    bv = cs.build_view()
    monkeypatch.setattr(adapter, "MAX_CALL_SITES", 3)
    calls, _owners = adapter.resolve_calls(bv, database, bv.functions + bv.functions, adapter.import_targets(bv))
    assert len(calls) == len({(c.site.address, c.spec.name) for c in calls})


# --------------------------------------------------------------------------- read-only helpers


def test_identify_at(database):
    sample = Sample(guids=(cs.IID_IMEDIACONTROL,), strings=(("new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}", False),))
    sample.bv.write_bytes(DATA + 0x200, FMTID_SUMMARY.to_bytes() + (2).to_bytes(4, "little"))
    assert adapter.identify_at(sample.bv, sample.guid_at[cs.IID_IMEDIACONTROL], database).endswith(
        "IID_IMediaControl, LIBID_QuartzNetTypeLib")
    assert "PKEY_Title (a PROPERTYKEY)" in adapter.identify_at(sample.bv, DATA + 0x200, database)
    text = adapter.identify_at(sample.bv, sample.string_at["new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"], database)
    assert "string containing {3E5FC7F9-9A51-4367-9063-A120244FBEC7}: CLSID_CMSTPLUA" in text
    assert adapter.identify_at(sample.bv, BASE + SIZE - 2, database).endswith("there is no GUID text")
    assert sample.bv.mutations == []


def test_find_guid_occurrences(database):
    sample = Sample(guids=(cs.IID_IUNKNOWN, cs.UNKNOWN_IID))
    found = adapter.find_guid_occurrences(sample.bv, [cs.IID_IUNKNOWN, cs.UNKNOWN_IID, cs.IID_IDISPATCH], database)
    assert found == {cs.IID_IUNKNOWN: [sample.guid_at[cs.IID_IUNKNOWN]],
                     cs.UNKNOWN_IID: [sample.guid_at[cs.UNKNOWN_IID]], cs.IID_IDISPATCH: []}
    assert adapter.find_guid_occurrences(sample.bv, [], database) == {}


def test_define_interfaces_from_the_catalog_in_a_bare_view():
    bv = bn.BinaryView(b"\x00" * 16, windows=False)
    defined, present, failed = adapter.define_interfaces(bv, ["IShellLinkW", "IStream", "INoSuchInterface"])
    assert failed == [] and present == [] and {"IShellLinkW", "IStream", "IShellLinkWVtbl"} <= set(defined) | set(
        bv.user_types)
    assert bv.user_types["IShellLinkWVtbl"].member_names[3] == "GetPath"
    assert "WIN32_FIND_DATAW" in bv.user_types  # a struct the methods point to, defined from win32metadata
    assert adapter.define_interfaces(bv, ["IShellLinkW"]) == ([], ["IShellLinkW"], [])


@pytest.mark.parametrize("windows", [False, True], ids=["bare view", "windows types"])
def test_every_bundled_interface_renders_and_parses(windows):
    """All ~7,800 interfaces of the catalog give C text that the strict parser accepts and that defines every
    type the bundle announces, in a view without Windows types and in one with them."""
    from com_guid.core.vtable import KNOWN_VTABLES, build_type_bundle

    bv = bn.BinaryView(b"", windows=windows)
    existing = set(bn.WINDOWS_PLATFORM_TYPES) if windows else set()
    failures = []
    for name in KNOWN_VTABLES:
        bundle = build_type_bundle([KNOWN_VTABLES[name]], calling_convention="__stdcall", existing=existing,
                                   types=KNOWN_VTABLES.types)
        try:
            parsed = {str(key) for key in bv.parse_types_from_string(bundle.source).types}
        except SyntaxError as exc:
            failures.append((name, str(exc)))
            continue
        missing = [d for d in bundle.defines if d not in parsed]
        if missing:
            failures.append((name, f"missing {missing[:3]}"))
        bv.parse_calls.clear()
    assert failures == [] and len(KNOWN_VTABLES) > 7800


# --------------------------------------------------------------------------- bounded data flow and cancellation


def _clsid_stores(f, a, base=-0x48):
    """Immediate stores that build CLSID_WbemLocator in four stack variables starting at ``base``."""
    d1, d2, d3, d4 = (f.add_var(f"var_{-(base + o):x}", stack=base + o) for o in (0, 4, 6, 8))
    data4 = int.from_bytes(cs.CLSID_WBEMLOCATOR.data4, "little")
    return d1, [cs.set_var(a, d1, cs.const(cs.CLSID_WBEMLOCATOR.data1), 4),
                cs.set_var(a + 4, d2, cs.const(cs.CLSID_WBEMLOCATOR.data2), 2),
                cs.set_var(a + 8, d3, cs.const(cs.CLSID_WBEMLOCATOR.data3), 2),
                cs.set_var(a + 12, d4, cs.const(data4), 8)]


def copy_cycle_sample():
    """``eax = ecx`` and ``ecx = eax`` in two blocks (each the only definition), ``call eax``, then
    ``CoCreateInstance(&stack_clsid, ...)`` whose CLSID is stored right before the odd call."""
    sample = Sample(guids=(cs.IID_IWBEMLOCATOR,), imports=("CoCreateInstance",))
    function = sample.bv.add_function(TEXT, TEXT + 0x100, name="cycle")
    eax, ecx = function.add_var("eax"), function.add_var("ecx")
    out = function.add_var("var_18", stack=-0x18)
    a = function.start
    clsid, stores = _clsid_stores(function, a + 8)
    cyclic = cs.call(a + 0x20, cs.var(eax), [])
    create = cs.call(a + 0x30, imp(sample, "CoCreateInstance"),
                     [cs.address_of(clsid), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                      cs.address_of(out)])
    instructions = [cs.set_var(a, eax, cs.var(ecx)), cs.set_var(a + 4, ecx, cs.var(eax))] + stores + [cyclic, create]
    function.set_instructions(instructions, blocks=[(0, 1, None), (1, 2, 0), (2, len(instructions), 1)])
    sample.bv.add_code_ref(sample.iat["CoCreateInstance"], function, create.address)
    return sample, function, cyclic, create


def test_a_register_copy_cycle_ends_and_does_not_hide_a_later_call(database):
    sample, function, cyclic, create = copy_cycle_sample()
    analysis = adapter._Analysis(sample.bv, function, adapter.import_targets(sample.bv))
    assert analysis._target_api(cyclic.dest, cyclic) is None  # no RecursionError
    sites = [found.site for found, _call in analysis.run()]
    assert [site.address for site in sites] == [create.address] and analysis.failed == set()
    assert sites[0].args[0].guid == cs.CLSID_WBEMLOCATOR
    result = run(sample.bv, database)
    call = result.calls[0].call
    assert call.clsid.guid == cs.CLSID_WBEMLOCATOR and call.clsid.info.symbol == "CLSID_WbemLocator"
    assert call.iid.info.symbol == "IID_IWbemLocator"
    assert var_types(function)["pWbemLocator"] == "IWbemLocator*"


def test_a_preceding_call_whose_writes_cannot_be_read_counts_as_a_clobber(database, monkeypatch):
    sample, function, _cyclic, create = copy_cycle_sample()

    def broken(self, instr):
        raise RuntimeError("an odd call")

    monkeypatch.setattr(adapter._Analysis, "_call_writes", broken)
    analysis = adapter._Analysis(sample.bv, function, adapter.import_targets(sample.bv))
    sites = [found.site for found, _call in analysis.run()]
    assert [site.address for site in sites] == [create.address] and analysis.failed == set()
    assert sites[0].args[0].kind == "address_of" and sites[0].args[0].guid is None  # the stores may be overwritten


def many_stack_guid_calls(count):
    """One function with ``count`` calls of ``CoCreateInstance(&stack_clsid, ...)``, each CLSID built by stores."""
    sample = Sample(guids=(cs.IID_IWBEMLOCATOR,), imports=("CoCreateInstance",))

    def build(f):
        out = f.add_var("var_18", stack=-0x18)
        code, refs = [], []
        for number in range(count):
            a = f.start + 0x20 * number
            clsid, stores = _clsid_stores(f, a, base=-0x100 - 0x10 * number)
            code += stores + [cs.call(a + 0x10, imp(sample, "CoCreateInstance"),
                                      [cs.address_of(clsid), cs.const(0), cs.const(1), g(sample, cs.IID_IWBEMLOCATOR),
                                       cs.address_of(out)])]
            refs.append((sample.iat["CoCreateInstance"], a + 0x10))
        return code, refs

    function = sample.function("many", build, size=0x20 * count + 0x20)
    return sample, function


def test_cancel_is_polled_inside_the_analysis_of_one_function(database, monkeypatch):
    sample, function = many_stack_guid_calls(200)
    state = {"classified": 0, "polls": 0}
    original = adapter._Analysis.classify

    def counting(self, instr):
        state["classified"] += 1
        return original(self, instr)

    def cancelled():
        if state["classified"]:  # count only the polls made while the function is being analysed
            state["polls"] += 1
        return state["polls"] > 5

    monkeypatch.setattr(adapter._Analysis, "classify", counting)
    result = adapter.run(sample.bv, database, adapter.RunOptions(), cancelled=cancelled)
    assert result.cancelled and 0 < state["classified"] < 20  # far fewer than the 200 call sites
    assert sample.bv.mutations == [] and sample.bv.user_symbols == {} and sample.bv.metadata == {}
    assert function.comments == {} and function.user_vars == {}


def test_the_pre_phases_stop_when_cancelled():
    sample, function = many_stack_guid_calls(3)
    targets = adapter.import_targets(sample.bv)
    assert adapter.candidate_functions(sample.bv, list(targets), cancelled=lambda: True) == []
    assert adapter.candidate_functions(sample.bv, list(targets)) == [function]
    assert adapter.called_globals(sample.bv, [function], targets, cancelled=lambda: True) == set()
    assert adapter.dynamic_targets(sample.bv, [function], {IDATA}, targets, cancelled=lambda: True) == {}


def test_the_writes_of_a_call_are_computed_once_per_analysis(database, monkeypatch):
    sample, function = many_stack_guid_calls(6)
    seen = []
    original = adapter._Analysis._call_writes

    def counting(self, instr):
        seen.append(instr.instr_index)
        return original(self, instr)

    monkeypatch.setattr(adapter._Analysis, "_call_writes", counting)
    calls, _owners = adapter.resolve_calls(sample.bv, database, [function], adapter.import_targets(sample.bv))
    assert len(calls) == 6 and all(call.clsid.guid == cs.CLSID_WBEMLOCATOR for call in calls)
    call_indexes = [instr.instr_index for instr in function.mlil.instructions
                    if instr.operation == bn.MediumLevelILOperation.MLIL_CALL]
    assert sorted(seen) == call_indexes[:-1]  # each preceding call once, although later sites scanned it again


# --------------------------------------------------------------------------- remediation regressions


def _forwarder(sample, f, rclsid, riid, ppv, operation=bn.MediumLevelILOperation.MLIL_CALL):
    return [cs.call(f.start, imp(sample, "CoCreateInstance"), [cs.var(rclsid), cs.const(0), cs.const(1),
                                                               cs.var(riid), cs.var(ppv)], operation=operation)], [
        (sample.iat["CoCreateInstance"], f.start)]


def _wrapper_caller(sample, target, clsid_first=True):
    def build(f):
        out = f.add_var("var_18")
        guids = [g(sample, cs.CLSID_WBEMLOCATOR), g(sample, cs.IID_IWBEMLOCATOR), cs.address_of(out)]
        if not clsid_first:
            guids.reverse()
        return [cs.call(f.start + 4, cs.const_ptr(target.start), guids)], [(target.start, f.start + 4)]
    return build


def test_a_wrapper_with_a_name_longer_than_a_spec_name_does_not_abort_the_run(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    long_name = "CComPtrBase<" + "X" * 600 + ">::CoCreateInstance"
    helper = sample.function(long_name, lambda f, a, b, c: _forwarder(sample, f, a, b, c),
                             params=("arg1", "arg2", "arg3"))
    user = sample.function("main", _wrapper_caller(sample, helper))
    result = run(sample.bv, database)  # raised ValueError("bad API name ...") before
    wrapped = [c.call for c in result.calls if c.call.spec.wraps == "CoCreateInstance"]
    assert len(wrapped) == 1 and wrapped[0].site.address == user.start + 4
    assert len(wrapped[0].spec.name) <= 512 and wrapped[0].spec.name.endswith(f"@{helper.start:x}")
    assert var_types(user) == {"pWbemLocator": "IWbemLocator*"}


def test_an_import_thunk_named_after_its_api_is_not_a_wrapper_of_it(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    thunk = sample.bv.add_function(TEXT + 0xF00, TEXT + 0xF08, name="CoCreateInstance", is_thunk=True)
    params = [thunk.add_param(p) for p in ("arg1", "arg2", "arg3")]
    instructions, refs = _forwarder(sample, thunk, *params, operation=bn.MediumLevelILOperation.MLIL_TAILCALL)
    thunk.set_instructions(instructions)
    for target, address in refs:
        sample.bv.add_code_ref(target, thunk, address)
    user = sample.function("main", _wrapper_caller(sample, thunk))
    result = run(sample.bv, database)
    mine = [c.call for c in result.calls if c.call.site.address == user.start + 4]
    assert len(mine) == 1 and mine[0].spec.wraps is None and mine[0].spec.name == "CoCreateInstance"
    assert "wraps" not in user.comments[user.start + 4]
    assert not any("forwards its parameters" in note for note in result.notes)


def test_a_jump_thunk_to_a_wrapper_is_a_wrapper_too(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    helper = sample.function("CreateObject", lambda f, a, b, c: _forwarder(sample, f, a, b, c),
                             params=("arg1", "arg2", "arg3"))
    thunk = sample.bv.add_function(TEXT + 0xF00, TEXT + 0xF08, name="j_CreateObject", is_thunk=True)
    params = [thunk.add_param(p) for p in ("arg1", "arg2", "arg3")]  # an incremental-linking jump stub
    thunk.set_instructions([cs.call(thunk.start, cs.const_ptr(helper.start), [cs.var(p) for p in params],
                                    operation=bn.MediumLevelILOperation.MLIL_TAILCALL)])
    sample.bv.add_code_ref(helper.start, thunk, thunk.start)
    user = sample.function("main", _wrapper_caller(sample, thunk))
    result = run(sample.bv, database)
    mine = [c.call for c in result.calls if c.call.site.address == user.start + 4]
    assert len(mine) == 1 and mine[0].spec.name == "j_CreateObject" and mine[0].spec.wraps == "CreateObject"
    assert mine[0].clsid.guid == cs.CLSID_WBEMLOCATOR and mine[0].iid.guid == cs.IID_IWBEMLOCATOR
    assert var_types(user) == {"pWbemLocator": "IWbemLocator*"}


def test_two_wrappers_with_one_name_keep_their_own_parameter_positions(database):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR), imports=("CoCreateInstance",))
    first = sample.function("CreateObject", lambda f, a, b, c: _forwarder(sample, f, a, b, c),
                            params=("arg1", "arg2", "arg3"))
    second = sample.function("CreateObject", lambda f, c, b, a: _forwarder(sample, f, a, b, c),
                             params=("arg1", "arg2", "arg3"))  # the same roles in reverse order
    one = sample.function("one", _wrapper_caller(sample, first))
    two = sample.function("two", _wrapper_caller(sample, second, clsid_first=False))
    result = run(sample.bv, database)
    by_site = {c.call.site.address: c.call for c in result.calls}
    for user in (one, two):
        call = by_site[user.start + 4]
        assert call.spec.wraps == "CoCreateInstance"
        assert call.clsid.guid == cs.CLSID_WBEMLOCATOR and call.iid.guid == cs.IID_IWBEMLOCATOR
        assert var_types(user) == {"pWbemLocator": "IWbemLocator*"}
    assert by_site[one.start + 4].spec.name != by_site[two.start + 4].spec.name


def test_a_scan_stopped_by_the_match_limit_retires_nothing(monkeypatch):
    import dataclasses

    bv = cs.build_view()
    run(bv, load_bundled())
    tail = cs.guid_address(cs.IID_IUNKNOWN)
    assert bv.user_symbols[tail].name == "IID_IUnknown"  # named by the scan alone
    limited = load_bundled()
    first = limited.find_known(bv.read(cs.RDATA, 16), base=cs.RDATA)[0]
    shifted = dataclasses.replace(first, address=first.address + 4)  # overlaps it: dropped after the scan

    def find_known(self, data, *, alignment=4, base=0, max_results=None):
        return [first, shifted]

    monkeypatch.setattr(type(limited), "find_known", find_known)
    monkeypatch.setattr(adapter, "MAX_MATCHES", 2)
    result = run(bv, limited)
    assert len(result.matches) == 1  # fewer than the limit, yet the scan stopped early
    assert tail in bv.user_symbols and bv.user_symbols[tail].name == "IID_IUnknown"
    assert result.summary.stale_removed == 0


def test_zero_filled_chunks_are_not_searched(database, monkeypatch):
    sample = Sample(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR))
    searched = []

    class Spy:
        def find_known(self, data, **kwargs):
            searched.append(len(data))
            return database.find_known(data, **kwargs)

    matches = adapter.find_known_guids(sample.bv, Spy(), ranges=[(BASE, TEXT), (RDATA, IDATA)])
    assert [m.guid for m in matches] == [cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR]
    assert searched == [IDATA - RDATA]  # the all-zero first segment is skipped
    windows = []
    real_iter_guids = adapter.iter_guids

    def iter_guids(data, **kwargs):
        windows.append(len(data))
        return real_iter_guids(data, **kwargs)

    monkeypatch.setattr(adapter, "iter_guids", iter_guids)
    adapter.find_candidates(sample.bv, database)
    assert len(windows) == 1  # only the non-executable region that holds bytes


def test_strings_are_listed_in_cancellable_windows(database, monkeypatch):
    texts = [("{4590F811-1D3A-11D0-891F-00AA004B2E24}", False), ("{DC12A687-737F-11CF-884D-00AA004B2E24}", True)]
    sample = Sample(strings=texts)
    expected = adapter.find_string_guids(sample.bv, database)
    assert [s.guid for s in expected] == [cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR]
    asked = []
    real = sample.bv.get_strings

    def get_strings(start=None, length=None):
        asked.append((start, length))
        return real(start, length)

    monkeypatch.setattr(sample.bv, "get_strings", get_strings)
    monkeypatch.setattr(adapter, "STRING_WINDOW", 0x80)
    found = adapter.find_string_guids(sample.bv, database)
    assert [(s.address, s.guid) for s in found] == [(s.address, s.guid) for s in expected]  # each string once
    assert asked and all(start is not None and length is not None for start, length in asked)
    asked.clear()
    assert adapter.find_string_guids(sample.bv, database, cancelled=lambda: len(asked) >= 1) == []
    assert len(asked) == 1  # cancellation is polled between windows
