"""COM call model: argument roles (checked against win32metadata), name normalisation and resolution."""

import gzip
import json
from pathlib import Path

import pytest

from com_guid.core.comcalls import (API_SPECS, ARG_ADDRESS_OF, ARG_CONST, ARG_OTHER, HANDWRITTEN_SPECS, MAX_ARGS,
                                    QUERY_INTERFACE, TYPE_SOURCE_FALLBACK, TYPE_SOURCE_KNOWN, TYPE_SOURCE_NONE,
                                    TYPE_SOURCE_VIEW, ApiSpec, Arg, CallSite, ComCall, GuidArg, choose_interface_type,
                                    normalize_api_name, resolve_call, unique_calls)
from com_guid.core.database import GUIDDatabase, GUIDInfo
from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID, NULL_GUID
from com_guid.core.vtable import KNOWN_VTABLES

SNAPSHOT = json.loads(gzip.decompress((Path(__file__).parent / "data" / "win32metadata_apis.json.gz").read_bytes()))

CLSID_LOCATOR = GUID.from_string("{4590F811-1D3A-11D0-891F-00AA004B2E24}")
IID_LOCATOR = GUID.from_string("{DC12A687-737F-11CF-884D-00AA004B2E24}")
IID_SERVICES = GUID.from_string("{9556DC99-828C-11CF-A37E-00AA003240C7}")
MEDIA = GUID.from_string("{56A868B1-0AD4-11CE-B03A-0020AF0BA770}")
UNKNOWN = GUID.from_string("{12345678-9ABC-4DEF-8123-456789ABCDEF}")


def database():
    db = GUIDDatabase()
    db.add(CLSID_LOCATOR, GUIDInfo("WbemLocator", "CLSID"))
    db.add(IID_LOCATOR, GUIDInfo("IWbemLocator", "IID"))
    db.add(IID_SERVICES, GUIDInfo("IWbemServices", "IID"))
    db.add(MEDIA, GUIDInfo("IMediaControl", "IID"))
    db.add(MEDIA, GUIDInfo("QuartzNetTypeLib", "LIBID"))
    return db


MEMORY = {0x1000: CLSID_LOCATOR, 0x1010: IID_LOCATOR, 0x1020: IID_SERVICES, 0x1030: MEDIA, 0x1040: UNKNOWN,
          0x1050: NULL_GUID}


def read(address):
    return MEMORY.get(address)


def co_create(clsid, iid, out=None):
    return CallSite(0x401000, "CoCreateInstance",
                    (Arg.const(clsid), Arg.const(0), Arg.const(1), Arg.const(iid), out or Arg.address_of("ppv")),
                    "main")


# --------------------------------------------------------------------------- the API table vs win32metadata

ROLE_NAME_HINTS = {"CLSID": ("clsid",), "IID": ("iid",), "LIBID": ("guid", "libid"), "SID": ("service",),
                   "GUID": ("guid",)}
# Hand-written roles whose metadata parameter name does not carry the hint (the Windows SDK names them so too).
NAME_EXCEPTIONS = {("StringFromIID", 0): "rclsid"}


def _metadata_role(function, name):
    """The role tools/gen_guid_db.py derives from a parameter name (the generated table must agree)."""
    lowered = name.lower()
    for hint, role in (("clsid", "CLSID"), ("libid", "LIBID"), ("service", "SID"), ("iid", "IID")):
        if hint in lowered:
            return role
    return "LIBID" if lowered in ("guid", "rguid") and "typelib" in function.lower() else "GUID"


def _positions(spec):
    found = [i for _r, i in spec.guid_args()] + [i for i, _x in spec.outputs()]
    found += list(spec.multi_qi or ()) + ([spec.text] if spec.text is not None else [])
    return found + ([spec.guid_out[0]] if spec.guid_out else [])


@pytest.mark.parametrize("name", sorted(n for n in API_SPECS if n != QUERY_INTERFACE))
def test_argument_positions_match_win32metadata(name):
    """Every spec, hand-written or generated, against the parameter names and sizes of Windows.Win32.winmd."""
    spec = API_SPECS[name]
    if name in SNAPSHOT["missing"]:
        # DllGetClassObject is exported by COM servers, not declared in win32metadata.  Its prototype in
        # combaseapi.h is DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID *ppv).
        assert name == "DllGetClassObject" and (spec.clsid, spec.iid, spec.out) == (0, 1, 2)
        return
    params = SNAPSHOT["functions"][name]["params"]
    positions = _positions(spec)
    if spec.returns is not None:  # an interface pointer as the return value: pointer-sized in the metadata
        assert SNAPSHOT["functions"][name]["ret"] == "ptr" and spec.returns in KNOWN_VTABLES
    else:
        assert positions, "a spec without a return value has argument roles"
    assert len(set(positions)) == len(positions) and max(positions, default=-1) < len(params), positions
    for role, index in spec.guid_args():
        param_name, abi = params[index]
        assert abi == "ptr", params[index]
        if name in HANDWRITTEN_SPECS:
            hints = (NAME_EXCEPTIONS[(name, index)],) if (name, index) in NAME_EXCEPTIONS else ROLE_NAME_HINTS[role]
            assert any(hint in param_name.lower() for hint in hints), (role, params[index])
        else:
            assert role == _metadata_role(name, param_name), (role, params[index])
    for index, _interface in spec.outputs():
        param_name, abi = params[index]
        assert abi == "ptr", params[index]
        if name in HANDWRITTEN_SPECS:
            assert param_name.startswith("pp"), params[index]
    if spec.multi_qi is not None:
        count, array = spec.multi_qi
        assert params[count][1] == "4" and params[array][1] == "ptr"
    if spec.text is not None:
        assert params[spec.text][1] == "ptr" and params[spec.text][0].startswith(("lpsz", "psz"))
    if spec.guid_out is not None:
        param_name, abi = params[spec.guid_out[0]]
        assert abi == "ptr" and spec.guid_out[1].lower() in param_name.lower(), params[spec.guid_out[0]]


def test_snapshot_lists_every_api():
    expected = {n for n in API_SPECS if n != QUERY_INTERFACE}
    assert set(SNAPSHOT["functions"]) | set(SNAPSHOT["missing"]) == expected
    assert SNAPSHOT["missing"] == ["DllGetClassObject"]
    assert len(API_SPECS) > 600 and set(HANDWRITTEN_SPECS) <= set(API_SPECS)


@pytest.mark.parametrize("name, roles, out", [
    ("SHCreateItemFromParsingName", (("IID", 2),), 3), ("D3D12CreateDevice", (("IID", 2),), 3),
    ("CreateDXGIFactory1", (("IID", 0),), 1), ("DWriteCreateFactory", (("IID", 1),), 2),
    ("AccessibleObjectFromWindow", (("IID", 2),), 3), ("StgCreateStorageEx", (("IID", 6),), 7),
    ("SHGetKnownFolderItem", (("GUID", 0), ("IID", 3)), 4), ("MFGetService", (("SID", 1), ("IID", 2)), 3),
    ("RoGetActivationFactory", (("IID", 1),), 2), ("DirectInput8Create", (("IID", 2),), 3),
    ("OleLoadPicture", (("IID", 3),), 4), ("CoGetInterceptor", (("IID", 0), ("IID", 2)), 3),
])
def test_generated_specs_of_common_apis(name, roles, out):
    spec = API_SPECS[name]
    assert spec.guid_args() == roles and spec.out == out and spec.module


@pytest.mark.parametrize("name, interface", [
    ("SHGetDesktopFolder", "IShellFolder"), ("CoGetMalloc", "IMalloc"), ("CreateBindCtx", "IBindCtx"),
    ("GetErrorInfo", "IErrorInfo"), ("LoadTypeLib", "ITypeLib"), ("GetRunningObjectTable", "IRunningObjectTable"),
    ("CreateStreamOnHGlobal", "IStream"), ("CoInternetCreateSecurityManager", "IInternetSecurityManager"),
])
def test_generated_fixed_out_interfaces(name, interface):
    assert API_SPECS[name].out_interface == interface


def test_query_interface_shape_and_guid_args_order():
    spec = API_SPECS[QUERY_INTERFACE]
    assert (spec.iid, spec.out) == (1, 2)
    assert API_SPECS["CoCreateInstance"].guid_args() == (("CLSID", 0), ("IID", 3))
    assert API_SPECS["OleCreate"].guid_args() == (("CLSID", 0), ("IID", 1))
    assert ApiSpec("X").guid_args() == ()


# --------------------------------------------------------------------------- names


@pytest.mark.parametrize("raw, expected", [
    ("CoCreateInstance", "CoCreateInstance"),
    ("__imp_CoCreateInstance", "CoCreateInstance"),
    ("_imp_CoGetClassObject", "CoGetClassObject"),
    ("__imp__CoCreateInstance@20", "CoCreateInstance"),
    ("_CoCreateInstance@20", "CoCreateInstance"),
    ("j_CoCreateInstance", "CoCreateInstance"),
    ("ole32.dll!CoCreateInstance", "CoCreateInstance"),
    ("api-ms-win-core-com-l1-1-0!CoCreateInstanceEx", "CoCreateInstanceEx"),
    ("  LoadRegTypeLib  ", "LoadRegTypeLib"),
    ("CoCreateInstanceW", None), ("cocreateinstance", None), ("CoCreateInstance@", None),
    ("CoCreateInstance@123456", None), ("", None), (None, None), (5, None), ("x" * 600, None),
    (QUERY_INTERFACE, None), ("IUnknown::QueryInterface", None), ("__imp_", None),
])
def test_normalize_api_name(raw, expected):
    assert normalize_api_name(raw) == expected


# --------------------------------------------------------------------------- model validation


def test_arg_constructors_and_validation():
    assert Arg.const(5) == Arg(ARG_CONST, 5)
    assert Arg.address_of("v", 8) == Arg(ARG_ADDRESS_OF, 8, "v")
    assert Arg.other() == Arg(ARG_OTHER)
    with pytest.raises(ValueError):
        Arg("pointer", 1)
    with pytest.raises(TypeError):
        Arg(ARG_CONST, "1")
    with pytest.raises(TypeError):
        Arg(ARG_CONST, True)


def test_call_site_validation():
    site = CallSite(1, "CoCreateInstance", [Arg.const(1)])
    assert isinstance(site.args, tuple)
    with pytest.raises(ValueError):
        CallSite(1, "CoCreateInstance", [Arg.other()] * (MAX_ARGS + 1))
    with pytest.raises(TypeError):
        CallSite(1, "CoCreateInstance", [5])


# --------------------------------------------------------------------------- resolution


def test_resolve_co_create_instance():
    call = resolve_call(co_create(0x1000, 0x1010), read, database())
    assert isinstance(call, ComCall)
    assert call.clsid == GuidArg("CLSID", 0, 0x1000, CLSID_LOCATOR, GUIDInfo("WbemLocator", "CLSID"))
    assert call.iid.symbol == "IID_IWbemLocator" and call.libid is None
    assert call.out == Arg.address_of("ppv") and call.interface == "IWbemLocator"
    assert [g.role for g in call.resolved_guids()] == ["CLSID", "IID"]


def test_unknown_guids_get_role_based_symbols():
    call = resolve_call(co_create(0x1040, 0x1040), read, database())
    assert call.clsid.info is None and call.clsid.symbol == "CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF"
    assert call.iid.symbol == "IID_12345678_9ABC_4DEF_8123_456789ABCDEF"
    assert call.interface is None


def test_names_are_role_specific():
    # The GUID is known as a CLSID only, so as an IID argument it stays unnamed.
    call = resolve_call(co_create(0x1010, 0x1000), read, database())
    assert call.clsid.info is None and call.iid.info is None
    libid = resolve_call(CallSite(2, "LoadRegTypeLib", (Arg.const(0x1030),) + (Arg.const(0),) * 3
                                  + (Arg.address_of("tl"),)), read, database())
    assert libid.libid.symbol == "LIBID_QuartzNetTypeLib" and libid.interface == "ITypeLib"


def test_unreadable_non_constant_and_null_arguments():
    call = resolve_call(co_create(0x9999, 0x1050), read, database())
    assert call.clsid == GuidArg("CLSID", 0, 0x9999) and call.clsid.symbol is None
    # The null GUID is IID_NULL: read, named after its role, but never looked up or annotated.
    assert call.iid.guid == NULL_GUID and call.iid.is_null and call.iid.info is None
    assert call.iid.symbol == "IID_NULL" and call.iid.resolved and not call.clsid.is_null
    assert list(call.resolved_guids()) == [] and call.interface is None
    assert resolve_call(co_create(0, 0x1050), read, database()).clsid.guid is None  # a NULL pointer: unread
    other = CallSite(3, "CoCreateInstance", (Arg.other(), Arg.const(0), Arg.const(1), Arg.address_of("x"),
                                             Arg.other()))
    resolved = resolve_call(other, read, database())
    assert resolved.clsid.address is None and resolved.iid.address is None and resolved.out is None
    assert list(resolved.resolved_guids()) == []


def test_negative_constants_and_reader_errors():
    def broken(address):
        raise ParseError("unreadable")

    call = resolve_call(co_create(-16, 0x1010), broken, database())
    assert call.clsid.address is None and call.iid.guid is None
    weird = resolve_call(co_create(0x1000, 0x1010), lambda a: "not a guid", database())
    assert weird.clsid.guid is None


def test_short_argument_lists():
    call = resolve_call(CallSite(4, "CoCreateInstance", (Arg.const(0x1000),)), read, database())
    assert call.clsid.symbol == "CLSID_WbemLocator" and call.iid == GuidArg("IID", 3) and call.out is None


def test_global_out_pointer_is_kept():
    call = resolve_call(co_create(0x1000, 0x1010, Arg.const(0x5000)), read, database())
    assert call.out == Arg.const(0x5000)


def test_query_interface_needs_a_readable_plausible_iid():
    def qi(iid_address):
        return CallSite(5, QUERY_INTERFACE, (Arg.other(), Arg.const(iid_address), Arg.address_of("out")))

    assert resolve_call(qi(0x1020), read, database()).interface == "IWbemServices"
    unknown = resolve_call(qi(0x1040), read, database())  # unknown, but a well-formed RFC 4122 GUID
    assert unknown.interface is None and unknown.iid.symbol == "IID_12345678_9ABC_4DEF_8123_456789ABCDEF"
    assert unknown.out == Arg.address_of("out")
    clsid_as_iid = resolve_call(qi(0x1000), read, database())  # known only as a CLSID: no IID name
    assert clsid_as_iid.iid.info is None and clsid_as_iid.interface is None
    assert resolve_call(qi(0x1050), read, database()) is None  # the null GUID
    assert resolve_call(qi(0x9999), read, database()) is None  # unreadable
    assert resolve_call(CallSite(5, QUERY_INTERFACE, (Arg.other(),)), read, database()) is None


def test_unknown_api_and_fixed_out_interfaces():
    assert resolve_call(CallSite(6, "MessageBoxW", ()), read, database()) is None
    active = resolve_call(CallSite(7, "GetActiveObject", (Arg.const(0x1000), Arg.const(0), Arg.address_of("u"))),
                          read, database())
    assert active.interface == "IUnknown" and active.clsid.symbol == "CLSID_WbemLocator"
    stream = resolve_call(CallSite(8, "CoMarshalInterThreadInterfaceInStream",
                                   (Arg.const(0x1010), Arg.other(), Arg.address_of("s"))), read, database())
    assert stream.interface == "IStream" and stream.iid.symbol == "IID_IWbemLocator"


def test_choose_interface_type():
    assert choose_interface_type("IWbemLocator", {"IWbemLocator"}) == ("IWbemLocator", TYPE_SOURCE_VIEW)
    assert choose_interface_type("IWbemLocator", set()) == ("IWbemLocator", TYPE_SOURCE_KNOWN)
    assert choose_interface_type("IFancy", set()) == ("IUnknown", TYPE_SOURCE_FALLBACK)
    assert choose_interface_type(None, {"IUnknown"}) == ("IUnknown", TYPE_SOURCE_FALLBACK)
    assert choose_interface_type("IFancy", set(), fallback_to_iunknown=False) == (None, TYPE_SOURCE_NONE)
    assert choose_interface_type("IFancy", {"IFancy"}, fallback_to_iunknown=False) == ("IFancy", TYPE_SOURCE_VIEW)


def test_unique_calls_orders_and_deduplicates():
    db = database()
    first = resolve_call(co_create(0x1000, 0x1010), read, db)
    later = resolve_call(CallSite(0x500000, "CoCreateInstance", first.site.args), read, db)
    duplicate = resolve_call(co_create(0x1040, 0x1040), read, db)  # same address, same API as ``first``
    assert unique_calls([later, first, duplicate]) == (first, later)
