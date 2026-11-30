"""Interface vtables: contents checked against win32metadata, C rendering (golden) and fallbacks."""

import json
import re
from pathlib import Path

import pytest

from com_guid.core.database import load_bundled
from com_guid.core.guid import GUID
from com_guid.core.vtable import (COMMON_INTERFACES, DEFAULT_CALLING_CONVENTION, FALLBACK_TYPES,
                                  HANDWRITTEN_VTABLES, KNOWN_VTABLES, PRIMITIVE_TYPES, InterfaceVTable, TypeBundle,
                                  VTableMethod, abi_class, base_type_name, build_type_bundle, fallback_bundle,
                                  generate_struct_def, interface_names, referenced_types, vtable_slots)

SNAPSHOT = json.loads((Path(__file__).parent / "data" / "win32metadata_vtables.json").read_text(encoding="utf-8"))

GOLDEN_IWBEMLOCATOR = """\
struct IWbemContext;
struct IWbemLocator;
struct IWbemLocatorVtbl;
struct IWbemServices;

struct IWbemLocator
{
    struct IWbemLocatorVtbl* lpVtbl;
};

struct IWbemLocatorVtbl
{
    HRESULT (__stdcall *QueryInterface)(struct IWbemLocator* This, REFIID riid, void** ppvObject);
    ULONG (__stdcall *AddRef)(struct IWbemLocator* This);
    ULONG (__stdcall *Release)(struct IWbemLocator* This);
    HRESULT (__stdcall *ConnectServer)(struct IWbemLocator* This, BSTR strNetworkResource, BSTR strUser, \
BSTR strPassword, BSTR strLocale, LONG lSecurityFlags, BSTR strAuthority, struct IWbemContext* pCtx, \
struct IWbemServices** ppNamespace);
};
"""

GOLDEN_IUNKNOWN_NO_CONVENTION = """\
struct IUnknown;
struct IUnknownVtbl;

struct IUnknown
{
    struct IUnknownVtbl* lpVtbl;
};

struct IUnknownVtbl
{
    HRESULT (*QueryInterface)(struct IUnknown* This, REFIID riid, void** ppvObject);
    ULONG (*AddRef)(struct IUnknown* This);
    ULONG (*Release)(struct IUnknown* This);
};
"""

# --------------------------------------------------------------------------- contents


def test_required_interfaces_and_slot_counts():
    assert {"IUnknown", "IDispatch", "IWbemLocator", "IWbemServices", "ITaskService",
            "IBackgroundCopyManager"} <= set(KNOWN_VTABLES)
    counts = {name: len(vtable.methods) for name, vtable in HANDWRITTEN_VTABLES.items()}
    assert counts == {"IUnknown": 3, "IDispatch": 7, "IClassFactory": 5, "IWbemLocator": 4, "IWbemServices": 26,
                      "ITaskService": 16, "IBackgroundCopyManager": 7}
    assert all(KNOWN_VTABLES[name] is vtable for name, vtable in HANDWRITTEN_VTABLES.items())  # they win
    assert len(KNOWN_VTABLES) > 7800
    generated = {"IEnumWbemClassObject": 8, "IWbemClassObject": 27, "ITaskFolder": 20, "IStream": 14,
                 "IShellLinkW": 21, "IFileOperation": 23, "IBackgroundCopyJob": 35}
    assert {name: len(KNOWN_VTABLES[name].methods) for name in generated} == generated


@pytest.mark.parametrize("interface, method, index", [
    ("IUnknown", "QueryInterface", 0), ("IUnknown", "AddRef", 1), ("IUnknown", "Release", 2),
    ("IDispatch", "GetTypeInfoCount", 3), ("IDispatch", "Invoke", 6),
    ("IWbemLocator", "ConnectServer", 3),
    ("IWbemServices", "OpenNamespace", 3), ("IWbemServices", "GetObject", 6), ("IWbemServices", "ExecQuery", 20),
    ("IWbemServices", "ExecMethodAsync", 25),
    ("ITaskService", "GetFolder", 7), ("ITaskService", "NewTask", 9), ("ITaskService", "Connect", 10),
    ("IBackgroundCopyManager", "CreateJob", 3), ("IBackgroundCopyManager", "GetErrorDescription", 6),
    ("IClassFactory", "CreateInstance", 3),
])
def test_slot_indices(interface, method, index):
    vtable = KNOWN_VTABLES[interface]
    assert vtable.method(method).index == index
    assert vtable.method_at_offset(index * 8, 8).name == method
    assert vtable.method_at_offset(index * 4, 4).name == method


def test_inheritance_prefixes():
    unknown = KNOWN_VTABLES["IUnknown"].methods
    dispatch = KNOWN_VTABLES["IDispatch"].methods
    for name, vtable in HANDWRITTEN_VTABLES.items():
        assert vtable.methods[:3] == unknown
        expected_base = {"IUnknown": None, "ITaskService": "IDispatch"}.get(name, "IUnknown")
        assert vtable.base == expected_base
    assert KNOWN_VTABLES["ITaskService"].methods[:7] == dispatch
    assert KNOWN_VTABLES["ITaskFolder"].methods[:7] == dispatch  # a generated interface on a hand-written base


def test_every_generated_vtable_is_consistent():
    """Each of the ~7,800 interfaces: slots numbered from 0, its base's slots first, IUnknown's at the start."""
    unknown = KNOWN_VTABLES["IUnknown"].methods
    reaches_unknown = 0
    for name in KNOWN_VTABLES:
        vtable = KNOWN_VTABLES[name]
        assert vtable.name == name and [m.index for m in vtable.methods] == list(range(len(vtable.methods)))
        if vtable.base is not None:
            base = KNOWN_VTABLES[vtable.base]
            assert vtable.methods[:len(base.methods)] == base.methods
        if KNOWN_VTABLES.derives_from(name, "IUnknown"):
            reaches_unknown += 1
            assert vtable.methods[:3] == unknown
    assert reaches_unknown > 7700


def test_iids_match_the_bundled_database():
    db = load_bundled()
    for name, vtable in HANDWRITTEN_VTABLES.items():
        assert db.lookup_kind(vtable.iid, "IID").name == name
    with_iid = 0
    for name in KNOWN_VTABLES:
        vtable = KNOWN_VTABLES[name]
        if vtable.iid is None:
            continue
        with_iid += 1
        assert KNOWN_VTABLES.name_for_iid(vtable.iid) == name or db.lookup_kind(vtable.iid, "IID") is not None
        assert db.lookup_kind(vtable.iid, "IID") is not None, name
    assert with_iid > 7700


@pytest.mark.parametrize("name", sorted(HANDWRITTEN_VTABLES))
def test_vtables_match_win32metadata(name):
    """Method order, parameter names and size classes equal Windows.Win32.winmd (see tools/gen_guid_db.py)."""
    reference = SNAPSHOT["interfaces"][name]
    vtable = KNOWN_VTABLES[name]
    assert reference["base"] == vtable.base
    assert reference["iid"] == str(vtable.iid)
    inherited = len(KNOWN_VTABLES[vtable.base].methods) if vtable.base else 0
    own = vtable.methods[inherited:]
    assert [m["name"] for m in reference["methods"]] == [m.name for m in own]
    for expected, method in zip(reference["methods"], own):
        assert [p[0] for p in expected["params"]] == [n for _t, n in method.params], method.name
        assert [p[1] for p in expected["params"]] == [abi_class(t) for t, _n in method.params], method.name
        assert expected["return"] == abi_class(method.ret_type), method.name


def test_snapshot_covers_exactly_the_bundled_vtables():
    assert set(SNAPSHOT["interfaces"]) == set(HANDWRITTEN_VTABLES)
    assert "win32metadata 63.0.31" in SNAPSHOT["source"]


def test_slots_mapping():
    slots = vtable_slots(KNOWN_VTABLES["IWbemLocator"], 8)
    assert slots == {0: "QueryInterface", 8: "AddRef", 16: "Release", 24: "ConnectServer"}
    vtable = KNOWN_VTABLES["IWbemLocator"]
    assert vtable.method_at_offset(32, 8) is None
    assert vtable.method_at_offset(4, 8) is None
    assert vtable.method_at_offset(-8, 8) is None
    assert vtable.method_at_offset(0, 0) is None
    assert vtable.method("Nope") is None
    assert vtable.vtbl_name == "IWbemLocatorVtbl"


# --------------------------------------------------------------------------- C rendering (golden)


def test_generate_struct_def_golden():
    assert generate_struct_def(KNOWN_VTABLES["IWbemLocator"]) == GOLDEN_IWBEMLOCATOR


def test_generate_struct_def_without_calling_convention_golden():
    assert generate_struct_def(KNOWN_VTABLES["IUnknown"], calling_convention=None) == GOLDEN_IUNKNOWN_NO_CONVENTION


def test_existing_interfaces_are_referenced_by_plain_name():
    text = generate_struct_def(KNOWN_VTABLES["IWbemLocator"], existing=["IWbemServices", "IWbemContext"])
    assert "IWbemContext* pCtx, IWbemServices** ppNamespace" in text
    assert "struct IWbemServices;" not in text and "struct IWbemContext;" not in text
    assert "struct IWbemLocator;" in text  # the interface being defined keeps its struct tag


def test_every_method_is_rendered_in_slot_order():
    for vtable in list(HANDWRITTEN_VTABLES.values()) + [KNOWN_VTABLES[n] for n in COMMON_INTERFACES]:
        text = generate_struct_def(vtable)
        names = re.findall(r"\(__stdcall \*(\w+)\)", text)
        assert names == [m.name for m in vtable.methods]
        assert text.count("struct " + vtable.name + "* This") == len(vtable.methods)


@pytest.mark.parametrize("convention", ["__cdecl", "__fastcall", "__thiscall", "__stdcall"])
def test_supported_calling_conventions(convention):
    text = generate_struct_def(KNOWN_VTABLES["IUnknown"], calling_convention=convention)
    assert f"({convention} *QueryInterface)" in text


def test_unsupported_calling_convention():
    with pytest.raises(ValueError):
        generate_struct_def(KNOWN_VTABLES["IUnknown"], calling_convention="__vectorcall); evil(")


# --------------------------------------------------------------------------- bundles and fallbacks


def test_bundle_adds_fallbacks_for_missing_types_in_dependency_order():
    bundle = build_type_bundle([KNOWN_VTABLES["IUnknown"]])
    assert bundle.defines == ("HRESULT", "ULONG", "_GUID", "GUID", "REFIID", "IUnknown", "IUnknownVtbl")
    assert bundle.source.index("typedef struct _GUID GUID;") < bundle.source.index("typedef GUID const* REFIID;")
    assert bundle.source.index("typedef GUID const* REFIID;") < bundle.source.index("struct IUnknown\n{")
    assert bundle.forward_declared == ()


def test_bundle_skips_types_the_view_has():
    windows = ["HRESULT", "ULONG", "GUID", "_GUID"]
    bundle = build_type_bundle([KNOWN_VTABLES["IUnknown"]], existing=windows)
    assert bundle.defines == ("REFIID", "IUnknown", "IUnknownVtbl")
    assert "typedef int32_t HRESULT" not in bundle.source


def test_bundle_defines_only_the_alias_when_the_struct_tag_exists():
    bundle = build_type_bundle([KNOWN_VTABLES["IUnknown"]], existing=["HRESULT", "ULONG", "_GUID"])
    assert "typedef struct _GUID GUID;" in bundle.source and "struct _GUID\n{" not in bundle.source
    assert bundle.defines[:2] == ("GUID", "REFIID")


def test_bundle_with_several_interfaces_shares_forward_declarations():
    bundle = build_type_bundle([KNOWN_VTABLES["IWbemLocator"], KNOWN_VTABLES["IWbemServices"]])
    assert bundle.source.count("struct IWbemServices;") == 1
    assert "struct IWbemServices** ppNamespace" in bundle.source
    assert set(bundle.forward_declared) == {"IWbemCallResult", "IWbemClassObject", "IWbemContext",
                                            "IWbemObjectSink", "IEnumWbemClassObject"}
    assert bundle.defines[-4:] == ("IWbemLocator", "IWbemLocatorVtbl", "IWbemServices", "IWbemServicesVtbl")


def test_bundle_argument_checks():
    with pytest.raises(ValueError):
        build_type_bundle([KNOWN_VTABLES["IUnknown"], KNOWN_VTABLES["IUnknown"]])
    with pytest.raises(TypeError):
        build_type_bundle(["IUnknown"])
    assert build_type_bundle([]) == TypeBundle("", ())


def test_fallback_bundle():
    bundle = fallback_bundle(["GUID"])
    assert bundle.defines == ("_GUID", "GUID")
    assert fallback_bundle(["GUID"], existing=["GUID"]) == TypeBundle("", ())
    assert fallback_bundle(["DISPPARAMS"]).defines == ("UINT", "DISPID", "tagVARIANT", "VARIANT", "tagDISPPARAMS",
                                                       "DISPPARAMS")
    with pytest.raises(ValueError):
        fallback_bundle(["IWbemLocator"])


def test_referenced_types():
    names = referenced_types([KNOWN_VTABLES["IDispatch"]])
    assert {"HRESULT", "REFIID", "GUID", "_GUID", "VARIANT", "tagVARIANT", "DISPPARAMS", "EXCEPINFO", "ITypeInfo",
            "IDispatch", "LPOLESTR", "DISPID", "LCID", "UINT", "WORD", "ULONG"} <= names
    assert "void" not in names
    assert interface_names([KNOWN_VTABLES["IDispatch"]]) == frozenset({"IDispatch", "ITypeInfo"})


def _size(type_text, pointer):
    abi = abi_class(type_text)
    sizes = {"1": 1, "2": 2, "4": 4, "8": 8, "ptr": pointer}
    if abi in sizes:
        return sizes[abi], sizes[abi]
    return _layout(FALLBACK_TYPES[abi.split(":", 1)[1]].declaration, pointer)


def _layout(declaration, pointer):
    """Size and alignment of the struct in a fallback declaration (natural alignment, like MSVC)."""
    body = declaration.split("{", 1)[1].split("}", 1)[0]
    offset, alignment = 0, 1
    for member in filter(None, (line.strip().rstrip(";") for line in body.splitlines())):
        match = re.fullmatch(r"(.+?)\s+(\w+)(?:\[(\d+)\])?", member)
        size, align = _size(match.group(1).replace(" ", ""), pointer)
        count = int(match.group(3) or 1)
        offset = (offset + align - 1) // align * align + size * count
        alignment = max(alignment, align)
    return (offset + alignment - 1) // alignment * alignment, alignment


@pytest.mark.parametrize("name, x86, x64", [
    ("GUID", 16, 16), ("VARIANT", 16, 24), ("DISPPARAMS", 16, 24), ("EXCEPINFO", 32, 64),
])
def test_fallback_struct_sizes_match_the_windows_sdk(name, x86, x64):
    declaration = FALLBACK_TYPES[name].declaration
    assert _layout(declaration, 4)[0] == x86
    assert _layout(declaration, 8)[0] == x64


def test_every_referenced_name_is_primitive_fallback_or_interface():
    for vtable in HANDWRITTEN_VTABLES.values():
        for method in vtable.methods:
            for type_text in (method.ret_type,) + tuple(t for t, _n in method.params):
                name, stars = base_type_name(type_text)
                if name in PRIMITIVE_TYPES or name in FALLBACK_TYPES:
                    continue
                assert re.fullmatch(r"I[A-Z]\w+", name) and stars >= 1, type_text


def test_every_generated_name_resolves():
    """Generated signatures and catalog members name primitives, fallbacks, catalog types or interfaces, and
    interfaces (and only interfaces) appear behind pointers only."""
    types = KNOWN_VTABLES.types
    interfaces = set(KNOWN_VTABLES)
    unresolved = set()

    def check(type_text):
        name, stars = base_type_name(type_text)
        if name in PRIMITIVE_TYPES or name in FALLBACK_TYPES or name in types:
            return
        assert name in interfaces, type_text
        assert stars >= 1, type_text

    for name in KNOWN_VTABLES:
        for method in KNOWN_VTABLES[name].methods:
            for type_text in (method.ret_type,) + tuple(t for t, _n in method.params):
                check(type_text)
    for item in types.values():
        for type_text in ([item.target] if not item.is_record else [m[0] for m in item.members]):
            check(type_text)
    assert not unresolved and len(types) > 4000


def test_abi_class_and_base_type_name():
    assert abi_class("void") == "void" and abi_class("void**") == "ptr" and abi_class("HRESULT") == "4"
    assert abi_class("VARIANT") == "struct:VARIANT" and abi_class("WORD") == "2" and abi_class("BSTR") == "ptr"
    assert base_type_name("IWbemServices**") == ("IWbemServices", 2)
    with pytest.raises(ValueError):
        abi_class("IWbemServices")
    for bad in ("const char*", "int[4]", "", "a b", None, "*x"):
        with pytest.raises(ValueError):
            base_type_name(bad)


# --------------------------------------------------------------------------- model validation


def test_method_and_vtable_validation():
    assert VTableMethod(0, "M", "HRESULT", [["int32_t", "a"]]).params == (("int32_t", "a"),)
    assert VTableMethod(3, "M", "HRESULT").offset(8) == 24
    bad_methods = [
        lambda: VTableMethod(-1, "M", "HRESULT"), lambda: VTableMethod(True, "M", "HRESULT"),
        lambda: VTableMethod(0, "1M", "HRESULT"), lambda: VTableMethod(0, "M", "HRESULT x"),
        lambda: VTableMethod(0, "M", "HRESULT", (("int32_t",),)), lambda: VTableMethod(0, "M", "HRESULT", (("int[2]", "a"),)),
        lambda: VTableMethod(0, "M", "HRESULT", (("int32_t", "This"),)),
        lambda: VTableMethod(0, "M", "HRESULT", (("int32_t", "a"), ("int32_t", "a"))),
        lambda: VTableMethod(0, "M", "HRESULT", (("int32_t", "a b"),)),
    ]
    for make in bad_methods:
        with pytest.raises(ValueError):
            make()
    method = VTableMethod(0, "M", "HRESULT")
    with pytest.raises(ValueError):
        InterfaceVTable("1Bad", (method,))
    with pytest.raises(ValueError):
        InterfaceVTable("IGap", (VTableMethod(1, "M", "HRESULT"),))
    with pytest.raises(ValueError):
        InterfaceVTable("IDup", (method, VTableMethod(1, "M", "HRESULT")))
    with pytest.raises(TypeError):
        InterfaceVTable("IBadIid", (method,), iid="{00000000-0000-0000-C000-000000000046}")
    custom = InterfaceVTable("IMine", [method], None, GUID.from_string("{11111111-2222-4333-8444-555555555555}"))
    assert generate_struct_def(custom).count("struct IMine* This") == 1


def test_known_vtables_mapping_is_read_only():
    with pytest.raises(TypeError):
        KNOWN_VTABLES["IEvil"] = KNOWN_VTABLES["IUnknown"]
    with pytest.raises(TypeError):
        FALLBACK_TYPES["X"] = FALLBACK_TYPES["GUID"]
    assert DEFAULT_CALLING_CONVENTION == "__stdcall"
