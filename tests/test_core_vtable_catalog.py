"""The generated interface catalog: loading, flattening, method outputs and C rendering of catalog types."""

import threading

import pytest

from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID
from com_guid.core.vtable import (COMMON_INTERFACES, HANDWRITTEN_VTABLES, KNOWN_VTABLES, CatalogType,
                                  InterfaceCatalog, InterfaceVTable, MethodOutput, VTableMethod, abi_class,
                                  build_type_bundle, generate_struct_def, interface_names, referenced_types)

IFOO = "11111111-2222-4333-8444-555555555555"
IBAR = "22222222-3333-4444-8555-666666666666"


def document(**changes):
    doc = {
        "format": "com-guid-interfaces", "version": 1, "source": "unit test",
        "interfaces": [
            ["IFoo", "IUnknown", IFOO, [
                ["GetRect", "HRESULT", [["RECT*", "prc", "o"]]],
                ["Open", "HRESULT", [["REFIID", "riid", "k"], ["void**", "ppv", "oc"]]],
                ["GetBar", "HRESULT", [["IBar**", "ppBar", "o"], ["MODE", "mode", ""]]],
                ["Release", "ULONG", []],  # an overload of a base method name
            ]],
            ["IBar", "IFoo", IBAR, [["Paint", "HRESULT", [["POINT", "pt", ""], ["WRAP", "w", ""]]]]],
            ["INoGuid", "", "", [["Ping", "void", []]]],
        ],
        "types": [
            ["MODE", "typedef", "int32_t"],
            ["PMODE", "typedef", "MODE*"],
            ["RECT", "struct", 0, [["int32_t", "left", 0], ["int32_t", "top", 0], ["POINT*", "anchor", 0]]],
            ["POINT", "struct", 0, [["int32_t", "x", 0], ["int32_t", "y", 0]]],
            ["WRAP", "struct", 1, [["PACKED", "inner", 0], ["uint8_t", "tail", 2]]],
            ["PACKED", "union", 0, [["uint16_t", "a", 0], ["IBar*", "bar", 0]]],
        ],
    }
    doc.update(changes)
    return doc


def catalog(**changes):
    return InterfaceCatalog.from_document(document(**changes))


def test_flattening_overrides_and_renamed_overloads():
    cat = catalog()
    foo, bar = cat["IFoo"], cat["IBar"]
    assert [m.name for m in foo.methods] == ["QueryInterface", "AddRef", "Release", "GetRect", "Open", "GetBar",
                                             "Release2"]
    assert foo.methods[:3] == HANDWRITTEN_VTABLES["IUnknown"].methods  # the hand-written base
    assert bar.methods[:len(foo.methods)] == foo.methods and bar.methods[-1].name == "Paint"
    assert bar.base == "IFoo" and bar.iid == GUID.from_string(IBAR) and cat["INoGuid"].iid is None
    assert cat.name_for_iid(GUID.from_string(IFOO)) == "IFoo" and cat.name_for_iid(None) is None
    assert cat.name_for_iid(HANDWRITTEN_VTABLES["IDispatch"].iid) == "IDispatch"
    assert cat.derives_from("IBar", "IUnknown") and cat.derives_from("IBar", "IBar")
    assert not cat.derives_from("IFoo", "IBar") and not cat.derives_from("IMissing", "IUnknown")
    assert "IFoo" in cat and "IDispatch" in cat and 3 not in cat and "IMissing" not in cat
    assert len(cat) == len(set(HANDWRITTEN_VTABLES) | {"IFoo", "IBar", "INoGuid"}) and "IBar" in list(cat)
    assert cat["IFoo"] is foo and cat.source == "unit test" and cat.error is None
    with pytest.raises(KeyError):
        cat["IMissing"]
    assert cat.types["RECT"].members[2] == ("POINT*", "anchor", 0)


def test_broken_documents_keep_the_handwritten_vtables():
    bad_entries = [
        {"format": "other"}, {"version": 2}, {"interfaces": {}},
        {"interfaces": [["1Bad", "", "", []]]}, {"interfaces": [["IX", "1bad", "", []]]},
        {"interfaces": [["IX", "", "not a guid", []]]}, {"interfaces": [["IX", "", "", [["M", "HRESULT", "x"]]]]},
        {"interfaces": [["IX", "", "", [["M", "HRESULT", [["int[]", "a", ""]]]]]]},
        {"interfaces": [["IX", "", "", []], ["IX", "", "", []]]},
        {"types": [["T", "typedef"]]}, {"types": [["T", "enum", "int32_t"]]},
        {"types": [["T", "struct", 0, [["int32_t", "a", -1]]]]}, {"types": [["T", "struct", 3, [["int32_t", "a", 0]]]]},
        {"types": [["T", "struct", 0, []]]}, {"types": [["T", "struct", 0, [["int32_t", "a", 0], ["int32_t", "a", 0]]]]},
        {"types": [["T", "struct", 0, [["int32_t", "a"]]]]}, {"types": "x"},
    ]
    for changes in bad_entries:
        cat = catalog(**changes)
        assert "IUnknown" in cat and cat["IDispatch"] is HANDWRITTEN_VTABLES["IDispatch"]
        assert cat.error and "IFoo" not in cat

    def failing():
        raise OSError("missing file")

    unreadable = InterfaceCatalog(failing)
    assert len(unreadable) == len(HANDWRITTEN_VTABLES) and unreadable.error == "missing file"
    assert len(InterfaceCatalog()) == len(HANDWRITTEN_VTABLES)


def test_broken_base_chains():
    missing = catalog(interfaces=[["IX", "IGone", "", []]])
    with pytest.raises(ParseError):
        missing["IX"]
    circular = catalog(interfaces=[["IA", "IB", "", []], ["IB", "IA", "", []]])
    with pytest.raises(ParseError):
        circular["IA"]


def test_catalog_type_validation():
    assert CatalogType("T", "typedef", "int32_t").is_record is False
    assert CatalogType("S", "union", members=[["int32_t", "a", 0]]).members == (("int32_t", "a", 0),)
    for make in (lambda: CatalogType("1T", "typedef", "int32_t"), lambda: CatalogType("T", "typedef", "x y"),
                 lambda: CatalogType("T", "typedef", "int32_t", (("int32_t", "a", 0),)),
                 lambda: CatalogType("T", "enum", "int32_t"),
                 lambda: CatalogType("S", "struct", members=(("int32_t", "a", True),)),
                 lambda: CatalogType("S", "struct", members=(("int32_t", "a", 0),), packing=3)):
        with pytest.raises(ValueError):
            make()


def test_abi_classes_through_the_catalog():
    types = catalog().types
    assert abi_class("MODE", types) == "4" and abi_class("PMODE", types) == "ptr"
    assert abi_class("RECT", types) == "struct:RECT" and abi_class("RECT*", types) == "ptr"
    with pytest.raises(ValueError):
        abi_class("IFoo", types)
    loop = {"A": CatalogType("A", "typedef", "B"), "B": CatalogType("B", "typedef", "A")}
    with pytest.raises(ValueError):
        abi_class("A", loop)


def test_method_outputs_and_guid_parameters():
    cat = catalog()
    foo = cat["IFoo"]
    assert foo.method("Open").outputs(cat) == (MethodOutput(1, None, 0),)
    assert foo.method("GetBar").outputs(cat) == (MethodOutput(0, "IBar", None),)
    assert foo.method("GetRect").outputs(cat) == ()
    assert foo.method("Open").guid_parameters() == ((0, "REFIID"),)
    unflagged = HANDWRITTEN_VTABLES["IClassFactory"].method("CreateInstance")
    assert unflagged.outputs(cat) == (MethodOutput(2, None, 1),)
    not_out = VTableMethod(0, "M", "HRESULT", (("IBar**", "pp"), ("REFIID", "riid"), ("void**", "ppv")), ("", "k", ""))
    assert not_out.outputs(cat) == ()  # neither [Out] nor [ComOutPtr]
    with pytest.raises(ValueError):
        VTableMethod(0, "M", "HRESULT", (("int32_t", "a"),), ("o", "c"))
    with pytest.raises(ValueError):
        VTableMethod(0, "M", "HRESULT", (("int32_t", "a"),), ("x",))
    assert VTableMethod(0, "M", "HRESULT").renamed(4, "N") == VTableMethod(4, "N", "HRESULT")


def test_bundle_defines_catalog_types_on_demand():
    cat = catalog()
    bundle = build_type_bundle([cat["IBar"]], existing=set(), types=cat.types, calling_convention=None)
    source = bundle.source
    # POINT by value and RECT as a direct pointee are defined; RECT's POINT* member only needs POINT declared.
    assert "struct POINT\n{" in source and "struct RECT\n{" in source and "    struct POINT* anchor;" in source
    assert source.index("struct POINT\n{") < source.index("struct WRAP\n{")
    assert "#pragma pack(push, 1)\nstruct WRAP\n{\n    union PACKED inner;\n    uint8_t tail[2];\n};\n" \
           "#pragma pack(pop)" in source
    assert "union PACKED\n{\n    uint16_t a;\n    struct IBar* bar;\n};" in source
    assert "typedef int32_t MODE;" in source and "PMODE" not in source  # only what the text needs
    assert "HRESULT (*Paint)(struct IBar* This, struct POINT pt, struct WRAP w);" in source
    assert "union PACKED;" in source and "struct IBar;" in source
    assert {"MODE", "POINT", "RECT", "PACKED", "WRAP", "IBar", "IBarVtbl"} <= set(bundle.defines)
    assert bundle.forward_declared == ()


def test_bundle_uses_existing_types_and_can_skip_definitions():
    cat = catalog()
    existing = {"HRESULT", "ULONG", "GUID", "_GUID", "REFIID", "RECT", "MODE"}
    bundle = build_type_bundle([cat["IFoo"]], existing=existing, types=cat.types)
    assert "RECT* prc" in bundle.source and "struct RECT" not in bundle.source
    assert "MODE mode" in bundle.source and "typedef int32_t MODE" not in bundle.source
    text = generate_struct_def(cat["IFoo"], types=cat.types)
    assert "struct RECT* prc" in text and "struct RECT;" in text and "struct RECT\n{" not in text
    assert "typedef" not in text
    asked = []

    class Lazy:
        def __contains__(self, name):
            asked.append(name)
            return name == "RECT"

    build_type_bundle([cat["IFoo"]], existing=Lazy(), types=cat.types)
    assert "RECT" in asked and "POINT" not in asked  # RECT exists, so its members are never looked at


def test_interface_and_referenced_names_with_a_catalog():
    cat = catalog()
    assert interface_names([cat["IBar"]], cat.types) == frozenset({"IBar"})  # IFoo is only its base
    names = interface_names([cat["IFoo"]], cat.types)
    assert "IBar" in names and "RECT" not in names and "MODE" not in names
    referenced = referenced_types([cat["IBar"]], cat.types)
    assert {"POINT", "WRAP", "PACKED", "MODE", "RECT", "HRESULT", "REFIID", "GUID", "_GUID", "IBar"} <= referenced


def test_common_interfaces_are_bundled():
    assert all(name in KNOWN_VTABLES for name in COMMON_INTERFACES)
    assert isinstance(KNOWN_VTABLES["IShellItem"], InterfaceVTable)


# --------------------------------------------------------------------------- malformed entries and concurrent first use


def test_a_parameter_that_is_an_object_is_a_parse_error():
    cat = catalog(interfaces=[["IFoo", "", "", [["M", "HRESULT", [{"a": 1}]]]]])
    assert "interface entry 0" in cat.error and "IFoo" not in cat
    assert cat["IUnknown"] is HANDWRITTEN_VTABLES["IUnknown"]
    for bad in ([["IFoo", "", "", [["M", "HRESULT", [["int32_t", "a"]]]]]],  # two items instead of three
                [["IFoo", "", "", [["M", "HRESULT", ["int32_t a"]]]]],
                [{"IFoo": 1, "b": 2, "c": 3, "d": 4}]):
        broken = catalog(interfaces=bad)
        assert broken.error.startswith("interface entry 0") and broken["IDispatch"] is HANDWRITTEN_VTABLES["IDispatch"]


SLOW_IID = GUID.from_string("33333333-4444-4555-8666-777777777777")


class _SlowVTable:
    """A stand-in vtable whose IID blocks the first time it is read, inside the catalog's first load."""

    name = "ISlow"

    def __init__(self, entered, release):
        self.entered, self.release, self.reads = entered, release, 0

    @property
    def iid(self):
        self.reads += 1
        if self.reads == 1:
            self.entered.set()
            assert self.release.wait(10)
        return SLOW_IID


def test_a_concurrent_first_use_sees_a_complete_catalog():
    entered, release = threading.Event(), threading.Event()
    cat = InterfaceCatalog.from_document(document(), overrides={"ISlow": _SlowVTable(entered, release)})
    results, errors = {}, []

    def look_up(key, iid):
        try:
            results[key] = cat.name_for_iid(iid)
        except Exception as exc:  # AttributeError on a half-published catalog
            errors.append(exc)

    first = threading.Thread(target=look_up, args=("first", GUID.from_string(IFOO)))
    first.start()
    assert entered.wait(10)  # the first thread is inside the load, after the document was parsed
    second = threading.Thread(target=look_up, args=("second", SLOW_IID))
    second.start()
    second.join(0.2)
    assert errors == [] and "second" not in results  # it waits for the load instead of reading a half catalog
    release.set()
    first.join(10)
    second.join(10)
    assert errors == [] and results == {"first": "IFoo", "second": "ISlow"}
    assert cat.error is None and "IFoo" in cat


def test_many_threads_load_the_catalog_once():
    loads = []

    def loader():
        loads.append(1)
        return document()

    cat = InterfaceCatalog(loader)
    start = threading.Barrier(8)
    results, errors = [], []

    def use():
        start.wait(10)
        try:
            results.append((cat.name_for_iid(GUID.from_string(IBAR)), "IFoo" in cat, len(cat.types)))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=use) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert errors == [] and loads == [1] and results == [("IBar", True, 6)] * 8
