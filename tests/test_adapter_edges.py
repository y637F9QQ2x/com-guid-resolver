"""bn_adapter edge cases of the data flow: expression forms, stack writes, producers, MULTI_QI and strings."""

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.comcalls import QUERY_INTERFACE, Arg
from com_guid.core.database import load_bundled

BASE = 0x10000000
GUIDS = BASE + 0x100


@pytest.fixture(scope="module")
def database():
    return load_bundled()


def view(guids=(cs.CLSID_WBEMLOCATOR, cs.IID_IWBEMLOCATOR, cs.IID_IDISPATCH)):
    bv = bn.BinaryView(bytes(0x2000), start=BASE)
    for number, guid in enumerate(guids):
        bv.write_bytes(GUIDS + 0x10 * number, guid.to_bytes())
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, BASE + 0x1000, "CoCreateInstance")
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, BASE + 0x1008, "IIDFromString")
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, BASE + 0x1010, "GetProcAddress")
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, BASE + 0x1018, "CoCreateInstanceEx")
    return bv


def analysis(bv, build, *, params=()):
    function = bv.add_function(BASE + 0x1800, BASE + 0x1900, name="f")
    parameters = [function.add_param(p) for p in params]
    function.set_instructions(build(function, *parameters))
    return adapter._Analysis(bv, function, adapter.import_targets(bv), resolvers=adapter.resolver_targets(bv))


def create(clsid_arg, out_arg, address=BASE + 0x1880, iid=None):
    return cs.call(address, cs.imported(BASE + 0x1000), [clsid_arg, cs.const(0), cs.const(1),
                                                          iid or cs.const_ptr(GUIDS + 0x10), out_arg])


def test_expression_forms_of_arguments():
    bv = view()

    def build(f, p0, p1):
        v, w, rax, rbx = f.add_var("v"), f.add_var("w"), f.add_var("rax"), f.add_var("rbx")
        return [cs.set_var(BASE + 0x1800, rax, cs.const_ptr(GUIDS)),
                cs.set_var(BASE + 0x1804, rbx, cs.address_of(w)),
                cs.set_var(BASE + 0x1806, p0, cs.load(cs.var(w))),  # the parameter is reassigned
                cs.set_var(BASE + 0x1808, p1, cs.const(5)),
                cs.call(BASE + 0x1810, cs.const_ptr(BASE + 0x1F00), [
                    cs.var(rax), cs.var(rbx), cs.add(cs.address_of(v), cs.const(8)), cs.add(cs.const(4),
                                                                                            cs.address_of(v)),
                    cs.add(cs.var(v), cs.const(0x10)), cs.add(cs.const(0x20), cs.var(v)), cs.var(p0),
                    cs.var(p1)])]

    a = analysis(bv, build, params=("arg1", "arg2"))
    call = a.calls[0]
    args = [a.to_arg(p, call) for p in call.params]
    v = next(var for var in a.function.vars if var.name == "v")
    assert args[0] == Arg.const(GUIDS)  # through the register's definition
    assert args[1].kind == "address_of" and args[1].var.name == "w"
    assert args[2] == Arg.address_of(v, 8) and args[3] == Arg.address_of(v, 4)
    assert args[4] == Arg.field(v, 0x10) and args[5] == Arg.field(v, 0x20)
    assert args[6] == Arg.other()  # a reassigned parameter is not forwarded
    assert args[7] == Arg.const(5)  # ... and one reassigned with a constant is that constant


def test_call_targets_through_registers_and_loads():
    bv = view()

    def build(f):
        rax, rcx, out = f.add_var("rax"), f.add_var("rcx"), f.add_var("out")
        return [cs.set_var(BASE + 0x1800, rax, cs.imported(BASE + 0x1000)),
                cs.set_var(BASE + 0x1804, rcx, cs.var(rax)),
                cs.call(BASE + 0x1810, cs.var(rcx), [cs.const_ptr(GUIDS), cs.const(0), cs.const(1),
                                                     cs.const_ptr(GUIDS + 0x10), cs.address_of(out)])]

    a = analysis(bv, build)
    assert [found.site.api for found, _call in a.run()] == ["CoCreateInstance"]


def test_get_proc_address_corner_cases():
    bv = view()
    bv.write_bytes(BASE + 0x1A00, b"NotAnApi\x00")

    def build(f):
        r1, r2, r3 = f.add_var("r1"), f.add_var("r2"), f.add_var("r3")
        return [cs.call(BASE + 0x1800, cs.load(cs.const_ptr(BASE + 0x1010)), [cs.const(0), cs.const(42)],
                        output=[r1]),  # by ordinal: unknown module, not resolved
                cs.call(BASE + 0x1808, cs.var(r1), []),
                cs.call(BASE + 0x1810, cs.imported(BASE + 0x1010), [cs.const(0)], output=[r2]),  # no name argument
                cs.call(BASE + 0x1818, cs.var(r2), []),
                cs.call(BASE + 0x1820, cs.imported(BASE + 0x1010), [cs.const(0), cs.const_ptr(BASE + 0x1A00)],
                        output=[r3]),
                cs.call(BASE + 0x1828, cs.var(r3), []),
                cs.call(BASE + 0x1830, cs.const_ptr(BASE + 0x1F00), [], output=[r1])]

    a = analysis(bv, build)
    assert a.run() == []
    assert adapter.dynamic_targets(bv, [], set(), {}) == {}


def test_vtable_forms():
    bv = view()

    def build(f):
        vt = f.add_var("vt", bn.Type("pointer", "IWbemServicesVtbl*"))
        obj, rax, out = f.add_var("obj"), f.add_var("rax"), f.add_var("out")
        return [cs.set_var(BASE + 0x1800, rax, cs.load(cs.var(obj))),
                cs.call(BASE + 0x1808, cs.load(cs.add(cs.const(0x30), cs.var(rax))),  # constant on the left
                        [cs.var(obj), cs.const(0), cs.const(0), cs.const(0), cs.address_of(out), cs.const(0)]),
                cs.call(BASE + 0x1810, cs.load_struct(cs.var(vt), 0),  # typed vtable of unknown origin: still QI
                        [cs.var(obj), cs.const_ptr(GUIDS + 0x20), cs.address_of(out)]),
                cs.call(BASE + 0x1818, cs.load_struct(cs.var(vt), 0x30),
                        [cs.var(obj), cs.const(0), cs.const(0), cs.const(0), cs.address_of(out), cs.const(0)]),
                cs.call(BASE + 0x1820, cs.load_struct(cs.const_ptr(5), 0), [])]

    a = analysis(bv, build)
    found = [(f.site.address, f.site.api) for f, _c in a.run()]
    assert found == [(BASE + 0x1810, QUERY_INTERFACE), (BASE + 0x1818, "IWbemServices::GetObject")]


def test_stack_writes_of_every_kind(database):
    bv = view()
    data4 = int.from_bytes(cs.CLSID_WBEMLOCATOR.data4, "little")

    def build(f):
        local = f.add_var("var_40", stack=-0x40)
        out = f.add_var("var_8", stack=-8)
        return [cs.set_var_field(BASE + 0x1800, local, 0, cs.const(cs.CLSID_WBEMLOCATOR.data1), 4),
                cs.set_var_field(BASE + 0x1804, local, 4, cs.const(cs.CLSID_WBEMLOCATOR.data2 |
                                                                   cs.CLSID_WBEMLOCATOR.data3 << 16), 4),
                cs.store(BASE + 0x1808, cs.add(cs.address_of(local), cs.const(8)), cs.const(data4), 8),
                create(cs.address_of(local), cs.address_of(out))]

    a = analysis(bv, build)
    call = a.run(lambda found: adapter.resolve_call(found.site, lambda x: adapter.read_guid(bv, x), database,
                                                    spec=found.spec))[0][1]
    assert call.clsid.info.symbol == "CLSID_WbemLocator"


def test_incomplete_or_overwritten_stack_guids(database):
    bv = view()

    def build(f):
        local, other = f.add_var("var_40", stack=-0x40), f.add_var("rax")
        out = f.add_var("var_8", stack=-8)
        return [cs.set_var(BASE + 0x1800, local, cs.load_struct(cs.const_ptr(GUIDS - 4), 4), 16),  # copy, offset 4
                create(cs.address_of(local), cs.address_of(out), BASE + 0x1810),
                cs.set_var_field(BASE + 0x1818, local, 4, cs.var(other), 4),  # an unknown value overwrites bytes
                create(cs.address_of(local), cs.address_of(out), BASE + 0x1820),
                create(cs.address_of(out), cs.address_of(local), BASE + 0x1828)]  # nothing written there

    a = analysis(bv, build)
    calls = [c for _f, c in a.run(lambda found: adapter.resolve_call(
        found.site, lambda x: adapter.read_guid(bv, x), database, spec=found.spec))]
    assert calls[0].clsid.info.symbol == "CLSID_WbemLocator"
    assert calls[1].clsid.guid is None and calls[2].clsid.guid is None


def test_iid_from_string_and_failed_producers(database):
    bv = view()
    bv.add_string(BASE + 0x1A00, "{DC12A687-737F-11CF-884D-00AA004B2E24}", wide=True)

    def build(f):
        iid, bad, half = f.add_var("var_30", stack=-0x30), f.add_var("var_50", stack=-0x50), f.add_var(
            "var_70", stack=-0x70)
        out = f.add_var("var_8", stack=-8)
        return [cs.call(BASE + 0x1800, cs.imported(BASE + 0x1008), [cs.const_ptr(BASE + 0x1A00), cs.address_of(iid)]),
                cs.call(BASE + 0x1808, cs.imported(BASE + 0x1008), [cs.const_ptr(BASE + 0x1F80), cs.address_of(bad)]),
                cs.call(BASE + 0x1810, cs.imported(BASE + 0x1008), [cs.const_ptr(BASE + 0x1A00),
                                                                    cs.add(cs.address_of(half), cs.const(8))]),
                create(cs.const_ptr(GUIDS), cs.address_of(out), BASE + 0x1820, cs.address_of(iid)),
                create(cs.const_ptr(GUIDS), cs.address_of(out), BASE + 0x1828, cs.address_of(bad)),
                create(cs.const_ptr(GUIDS), cs.address_of(out), BASE + 0x1830, cs.address_of(half))]

    a = analysis(bv, build)
    calls = {c.site.address: c for _f, c in a.run(lambda found: adapter.resolve_call(
        found.site, lambda x: adapter.read_guid(bv, x), database, spec=found.spec,
        read_text=lambda x: adapter.read_text(bv, x))) if c is not None}
    assert calls[BASE + 0x1820].iid.info.symbol == "IID_IWbemLocator"
    assert calls[BASE + 0x1828].iid.guid is None  # the string could not be read
    assert calls[BASE + 0x1830].iid.guid is None  # written only partly by the producer


def test_multi_qi_corner_cases():
    bv = view()

    def build(f):
        first, second, iid = f.add_var("var_80", stack=-0x80), f.add_var("var_68", stack=-0x68), f.add_var(
            "var_40", stack=-0x40)
        n = f.add_var("n")
        return [cs.set_var(BASE + 0x1800, first, cs.const_ptr(GUIDS + 0x20)),
                cs.set_var(BASE + 0x1804, second, cs.address_of(iid)),
                cs.set_var(BASE + 0x1808, iid, cs.load(cs.const_ptr(GUIDS + 0x10)), 16),
                cs.call(BASE + 0x1810, cs.imported(BASE + 0x1018), [cs.const_ptr(GUIDS), cs.const(0), cs.const(4),
                                                                    cs.const(0), cs.const(3), cs.address_of(first)]),
                cs.call(BASE + 0x1818, cs.imported(BASE + 0x1018), [cs.const_ptr(GUIDS), cs.const(0), cs.const(4),
                                                                    cs.const(0), cs.var(n), cs.address_of(first)]),
                cs.call(BASE + 0x1820, cs.imported(BASE + 0x1018), [cs.const_ptr(GUIDS), cs.const(0), cs.const(4),
                                                                    cs.const(0), cs.const(99), cs.address_of(first)]),
                cs.call(BASE + 0x1828, cs.imported(BASE + 0x1018), [cs.const_ptr(GUIDS), cs.const(0), cs.const(4),
                                                                    cs.const(0), cs.const(1), cs.var(n)]),
                cs.call(BASE + 0x1830, cs.imported(BASE + 0x1018), [cs.const_ptr(GUIDS), cs.const(0), cs.const(4),
                                                                    cs.const(0), cs.const(1),
                                                                    cs.const_ptr(BASE + 0x1FF8)])]

    a = analysis(bv, build)
    sites = {f.site.address: f.site for f, _c in a.run()}
    elements = sites[BASE + 0x1810].multi_qi
    assert elements[0] == Arg.const(GUIDS + 0x20)
    assert elements[1].kind == "address_of" and elements[1].guid == cs.IID_IWBEMLOCATOR  # a stack IID
    assert elements[2] == Arg.other()  # never written
    assert sites[BASE + 0x1818].multi_qi == () and sites[BASE + 0x1820].multi_qi == ()
    assert sites[BASE + 0x1828].multi_qi == ()
    assert sites[BASE + 0x1830].multi_qi == (Arg.other(),)  # a zero pointer in the global array


def test_scan_limits(monkeypatch, database):
    bv = view()

    def build(f):
        local, out = f.add_var("var_40", stack=-0x40), f.add_var("var_8", stack=-8)
        return [cs.set_var(BASE + 0x1800, local, cs.load(cs.const_ptr(GUIDS)), 16)] + [
            cs.nop(BASE + 0x1804)] * 5 + [create(cs.address_of(local), cs.address_of(out))]

    monkeypatch.setattr(adapter, "MAX_SCAN_INSTRUCTIONS", 3)
    a = analysis(bv, build)
    call = a.run(lambda found: adapter.resolve_call(found.site, lambda x: adapter.read_guid(bv, x), database,
                                                    spec=found.spec))[0][1]
    assert call.clsid.guid is None  # the store is further away than the scan looks


def test_string_scan_edge_cases(database):
    class NoStrings:
        pass

    assert adapter.find_string_guids(NoStrings(), database) == []

    class Failing:
        def get_strings(self):
            raise RuntimeError("no strings")

    assert adapter.find_string_guids(Failing(), database) == []
    bv = bn.BinaryView(bytes(0x400), start=0x1000)
    bv.add_string(0x1000, "short-string", wide=False)
    for number in range(4):
        bv.add_string(0x1100 + 0x40 * number, "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")
    assert len(adapter.find_string_guids(bv, database)) == 4
    assert len(adapter.find_string_guids(bv, database, limit=2)) == 2
    assert adapter.find_string_guids(bv, database, cancelled=lambda: True) == []


@pytest.mark.parametrize("text, vtable, expected", [
    ("IWbemLocator*", False, "IWbemLocator"), ("struct IWbemLocator*", False, "IWbemLocator"),
    ("IWbemLocator", False, None), ("struct IWbemLocatorVtbl*", True, "IWbemLocator"),
    ("Vtbl*", True, None), ("IWbemLocator*", True, None), ("const IFoo *", False, "IFoo"),
])
def test_type_names(text, vtable, expected):
    assert adapter._type_name(bn.Type("pointer", text), vtable=vtable) == expected


def test_type_name_of_odd_objects():
    class Unprintable:
        def __str__(self):
            raise RuntimeError("no text")

    assert adapter._type_name(None) is None and adapter._type_name(Unprintable()) is None


def test_symbol_names_with_odd_namespaces():
    class Namespace:
        def __str__(self):
            raise RuntimeError("bad")

    symbol = bn.Symbol(bn.SymbolType.ImportAddressSymbol, 1, "#162")
    symbol.namespace = Namespace()
    assert list(adapter._symbol_names(symbol))[0] == ("#162", None)
    symbol.namespace = "OLEAUT32"
    assert list(adapter._symbol_names(symbol))[0] == ("#162", "OLEAUT32")
    bv = bn.BinaryView(b"\x00" * 16)
    bv.auto_symbols.append(symbol)
    assert adapter.import_targets(bv) == {1: "LoadRegTypeLib"}


def test_api_list_and_reasons():
    assert adapter.api_list({"B": 1, "A": 3}) == "A (3 addresses), B"
    assert adapter.api_list({f"Api{n}": 1 for n in range(5)}, 2) == "Api0, Api1 ..."
    result = adapter.RunResult(targets={"CoCreateInstance": 2}, stats={"call sites examined": 4,
                                                                       "functions analysed": 1})
    assert result.no_calls_reason() == ("Supported APIs are present (CoCreateInstance (2 addresses)), but none of "
                                        "the 4 call site(s) in 1 function(s) could be read at MLIL.")


def test_identify_a_format_id_known_only_through_a_property_key(database):
    bv = bn.BinaryView(bytes(0x40), start=0x1000)
    fmtid = next(f for f, _pid, _name in database.property_keys() if not database.lookup_all(f))
    pid, name = next((p, n) for f, p, n in database.property_keys() if f == fmtid)
    bv.write_bytes(0x1000, fmtid.to_bytes() + pid.to_bytes(4, "little"))
    text = adapter.identify_at(bv, 0x1000, database)
    assert text == f"0x1000: {fmtid}: the format ID of a property key\nwith the property ID {pid} after it: {name} " \
                   "(a PROPERTYKEY)"


def test_definitions_at_the_first_instruction_count():
    bv = view()

    def build(f):
        rax, out, other = f.add_var("rax"), f.add_var("out"), f.add_var("other")
        return [cs.set_var(BASE + 0x1800, rax, cs.imported(BASE + 0x1000)),  # instruction 0
                cs.call(BASE + 0x1804, cs.var(rax), [cs.const_ptr(GUIDS), cs.const(0), cs.const(1),
                                                     cs.const_ptr(GUIDS + 0x10), cs.address_of(out)]),
                cs.set_var(BASE + 0x1808, rax, cs.var(other))]  # a second definition of rax later on

    a = analysis(bv, build)
    assert [found.site.api for found, _c in a.run()] == ["CoCreateInstance"]


def test_a_more_specific_variable_type_wins_over_an_earlier_fact(database):
    bv = view(guids=(cs.CLSID_WBEMLOCATOR, cs.UNKNOWN_IID))

    def build(f):
        svc = f.add_var("svc", bn.Type("pointer", "IWbemServices*"))
        out, rax = f.add_var("out"), f.add_var("rax")
        return [cs.call(BASE + 0x1800, cs.load(cs.load(cs.var(svc))), [cs.var(svc), cs.const_ptr(GUIDS + 0x10),
                                                                     cs.address_of(svc)]),  # QI: svc is IUnknown
                cs.set_var(BASE + 0x1808, rax, cs.load(cs.var(svc))),
                cs.call(BASE + 0x1810, cs.load_struct(cs.var(rax), 0x30), [cs.var(svc), cs.const(0), cs.const(0),
                                                                          cs.const(0), cs.address_of(out),
                                                                          cs.const(0)])]

    a = analysis(bv, build)
    calls = [c for _f, c in a.run(lambda found: adapter.resolve_call(found.site, lambda x: adapter.read_guid(bv, x),
                                                                     database, spec=found.spec))]
    assert [c.spec.name for c in calls] == [QUERY_INTERFACE, "IWbemServices::GetObject"]


def test_a_failed_string_window_is_logged_and_the_scan_goes_on(database, monkeypatch):
    bv = bn.BinaryView(bytes(0x400), start=0x1000)
    bv.add_string(0x1000, "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")
    bv.add_string(0x1300, "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")
    real = bv.get_strings

    def get_strings(start=None, length=None):
        if start == 0x1000:
            raise RuntimeError("window failed")
        return real(start, length)

    monkeypatch.setattr(bv, "get_strings", get_strings)
    monkeypatch.setattr(adapter, "STRING_WINDOW", 0x100)
    monkeypatch.setattr(adapter, "STRING_WINDOW_OVERLAP", 0)
    found, truncated = adapter._scan_string_guids(bv, database, cancelled=None, limit=adapter.MAX_STRING_GUIDS)
    assert [s.address for s in found] == [0x1300] and truncated  # the later window was still listed
    assert any(level == "warn" and "listing strings at 0x1000 failed" in text for level, text, _n in bn.LOG)

    class Failing:
        def get_strings(self):
            raise RuntimeError("no strings")

    assert adapter._scan_string_guids(Failing(), database, cancelled=None, limit=10) == ([], True)


def test_string_scan_limits_are_logged_and_flagged(database, monkeypatch):
    bv = bn.BinaryView(bytes(0x400), start=0x1000)
    for number in range(4):
        bv.add_string(0x1100 + 0x40 * number, "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")
    assert adapter._scan_string_guids(bv, database, cancelled=None, limit=10)[1] is False  # complete
    found, truncated = adapter._scan_string_guids(bv, database, cancelled=None, limit=2)
    assert len(found) == 2 and truncated
    assert any(level == "warn" and "stopped after 2 GUIDs in strings" in text for level, text, _n in bn.LOG)
    bn.LOG.clear()
    monkeypatch.setattr(adapter, "MAX_STRINGS", 3)
    found, truncated = adapter._scan_string_guids(bv, database, cancelled=None, limit=10)
    assert len(found) == 3 and truncated
    assert any(level == "warn" and "stopped after 3 strings" in text for level, text, _n in bn.LOG)


def test_a_string_with_more_guids_than_are_read_is_flagged(database):
    bv = bn.BinaryView(bytes(0x2000), start=0x1000)
    many = " ".join(f"{{3E5FC7F9-9A51-4367-9063-{number:012X}}}" for number in range(adapter.MAX_GUIDS_PER_TEXT + 3))
    bv.add_string(0x1000, many, wide=False)
    found, truncated = adapter._scan_string_guids(bv, database, cancelled=None, limit=adapter.MAX_STRING_GUIDS)
    assert len(found) == adapter.MAX_GUIDS_PER_TEXT and truncated
    assert any(level == "warn" and f"holds more than {adapter.MAX_GUIDS_PER_TEXT} GUIDs" in text
               for level, text, _n in bn.LOG)
    exact = " ".join(f"{{3E5FC7F9-9A51-4367-9063-{number:012X}}}" for number in range(adapter.MAX_GUIDS_PER_TEXT))
    bv = bn.BinaryView(bytes(0x2000), start=0x1000)
    bv.add_string(0x1000, exact, wide=False)
    found, truncated = adapter._scan_string_guids(bv, database, cancelled=None, limit=adapter.MAX_STRING_GUIDS)
    assert len(found) == adapter.MAX_GUIDS_PER_TEXT and not truncated  # exactly the cap: nothing left out


def test_an_incomplete_string_scan_is_noted_in_the_run_report(database, monkeypatch):
    bv = cs.build_view()
    bv.add_string(cs.DATA + 0x10, "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")
    bv.add_string(cs.DATA + 0x60, "{3E5FC7F9-9A51-4367-9063-A120244FBEC8}")
    monkeypatch.setattr(adapter, "MAX_STRING_GUIDS", 1)
    result = adapter.run(bv, database, adapter.RunOptions(), preview=True)
    assert len(result.strings) == 1
    assert any("GUID text in strings is incomplete" in note and "at least 1 GUIDs in strings" in note
               for note in result.notes)
    monkeypatch.setattr(adapter, "MAX_STRING_GUIDS", 10)
    complete = adapter.run(bv, database, adapter.RunOptions(), preview=True)
    assert len(complete.strings) == 2 and not any("GUID text in strings" in note for note in complete.notes)
