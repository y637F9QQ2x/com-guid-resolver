"""COM call model: spec validation, the lazy API catalog, ordinals, text and stack GUIDs, MULTI_QI, interface
methods, wrapper specs and interface conflicts."""

import pytest

from com_guid.core.comcalls import (API_SPECS, ARG_FIELD, ARG_PARAM, ARG_RESULT, HANDWRITTEN_SPECS, KIND_COMPARE,
                                    KIND_METHOD, MAX_ARGS, MAX_MULTI_QI, OLEAUT32_ORDINALS, QUERY_INTERFACE,
                                    RETURN_INDEX, ROLE_PROGID, ROLE_SID,
                                    ApiCatalog, ApiSpec, Arg, CallOutput, CallSite, ComCall, GuidArg,
                                    choose_variable_interface, derive_wrapper_spec, lookup_role, method_spec,
                                    normalize_api_name, resolve_call, role_of_parameter)
from com_guid.core.database import GUIDDatabase, GUIDInfo
from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID, NULL_GUID
from com_guid.core.vtable import KNOWN_VTABLES, InterfaceVTable, VTableMethod

CLSID_LOCATOR = GUID.from_string("{4590F811-1D3A-11D0-891F-00AA004B2E24}")
IID_LOCATOR = GUID.from_string("{DC12A687-737F-11CF-884D-00AA004B2E24}")
IID_DISPATCH = GUID.from_string("{00020400-0000-0000-C000-000000000046}")
SID_BROWSER = GUID.from_string("{4C96BE40-915C-11CF-99D3-00AA004AE837}")
SHELL = GUID.from_string("{72C24DD5-D70A-438B-8A42-98424B88AFB8}")


def database():
    db = GUIDDatabase()
    db.add(CLSID_LOCATOR, GUIDInfo("WbemLocator", "CLSID"))
    db.add(IID_LOCATOR, GUIDInfo("IWbemLocator", "IID"))
    db.add(IID_DISPATCH, GUIDInfo("IDispatch", "IID"))
    db.add(SID_BROWSER, GUIDInfo("IShellBrowser", "IID"))
    db.add(SID_BROWSER, GUIDInfo("SID_STopLevelBrowser", "GUID"))
    db.add(SHELL, GUIDInfo("WshShell", "CLSID"))
    db.add_progid("WScript.Shell", SHELL)
    return db


MEMORY = {0x1000: CLSID_LOCATOR, 0x1010: IID_LOCATOR, 0x1020: IID_DISPATCH, 0x1030: SID_BROWSER}
TEXT = {0x2000: "{4590F811-1D3A-11D0-891F-00AA004B2E24}", 0x2100: "WScript.Shell", 0x2200: "no guid here",
        0x2300: "Elevation:Administrator!new:{4590F811-1D3A-11D0-891F-00AA004B2E24}", 0x2400: "bad progid!"}


def read(address):
    return MEMORY.get(address)


def text(address):
    return TEXT.get(address)


# --------------------------------------------------------------------------- specs


def test_spec_validation():
    with pytest.raises(ValueError):
        ApiSpec("")
    with pytest.raises(ValueError):
        ApiSpec("X", clsid=MAX_ARGS)
    with pytest.raises(ValueError):
        ApiSpec("X", iid=True)
    with pytest.raises(ValueError):
        ApiSpec("X", extra_guids=(("BAD", 1),))
    with pytest.raises(ValueError):
        ApiSpec("X", extra_outs=((1, "not a name"),))
    with pytest.raises(ValueError):
        ApiSpec("X", out_interface="a b")
    with pytest.raises(ValueError):
        ApiSpec("X", multi_qi=(1,))
    with pytest.raises(ValueError):
        ApiSpec("X", text=0)  # a text argument needs its role
    with pytest.raises(ValueError):
        ApiSpec("X", text=0, text_role="LIBID")
    with pytest.raises(ValueError):
        ApiSpec("X", guid_out=(1, "LIBID"))
    with pytest.raises(ValueError):
        ApiSpec("X", kind="other")
    spec = ApiSpec("X", clsid=0, iid=3, service=1, extra_guids=[["GUID", 2], ("IID", 3)], out=4,
                   extra_outs=[[4, "IFoo"], (5, "IBar")])
    assert spec.guid_args() == (("CLSID", 0), ("SID", 1), ("GUID", 2), ("IID", 3))
    assert spec.outputs() == ((4, None), (5, "IBar"))


def test_handwritten_specs_extend_the_metadata():
    assert HANDWRITTEN_SPECS["CoGetObject"].text == 0 and HANDWRITTEN_SPECS["CoGetObject"].text_role == "CLSID"
    assert HANDWRITTEN_SPECS["CLSIDFromProgID"].guid_out == (1, "CLSID")
    assert HANDWRITTEN_SPECS["CLSIDFromProgID"].text_role == ROLE_PROGID
    assert HANDWRITTEN_SPECS["StringFromIID"].iid == 0  # its metadata parameter is called rclsid
    assert HANDWRITTEN_SPECS["CoCreateInstanceEx"].multi_qi == (4, 5)
    assert HANDWRITTEN_SPECS["IUnknown_QueryService"].service == 1
    assert HANDWRITTEN_SPECS[QUERY_INTERFACE].kind == KIND_METHOD
    assert API_SPECS["CoCreateInstance"] is HANDWRITTEN_SPECS["CoCreateInstance"]


def test_api_catalog_loading_and_errors():
    document = {"format": "com-guid-apis", "version": 1, "source": "test",
                "apis": [["MyCreate", "My.DLL", {"guids": [["CLSID", 0], ["IID", 1], ["IID", 3]], "iid": 1, "out": 2}],
                         ["MyOpen", "x.dll", {"guids": [["SID", 0]], "out": 1, "out_interface": "IStream",
                                              "extra_outs": [[2, "IBindCtx"]], "multi_qi": [3, 4]}]]}
    catalog = ApiCatalog.from_document(document, overrides={})
    assert len(catalog) == 2 and list(catalog) == ["MyCreate", "MyOpen"] and "MyCreate" in catalog
    create = catalog["MyCreate"]
    assert (create.clsid, create.iid, create.out, create.extra_guids, create.module) == (0, 1, 2, (("IID", 3),),
                                                                                         "my.dll")
    opened = catalog["MyOpen"]
    assert opened.service == 0 and opened.extra_outs == ((2, "IBindCtx"),) and opened.multi_qi == (3, 4)
    assert catalog.source == "test" and catalog.error is None and 5 not in catalog
    returning = ApiCatalog.from_document({"format": "com-guid-apis", "version": 1, "source": "t", "apis": [
        ["MakeStream", "shlwapi.dll", {"guids": [], "returns": "IStream"}]]}, overrides={})
    assert returning["MakeStream"].returns == "IStream" and returning["MakeStream"].primary_output == RETURN_INDEX
    for bad in ({"format": "x"}, {"format": "com-guid-apis", "version": 2, "apis": []},
                {"format": "com-guid-apis", "version": 1, "apis": {}},
                {"format": "com-guid-apis", "version": 1, "apis": [["1bad", "", {}]]},
                {"format": "com-guid-apis", "version": 1, "apis": [["X", "", {"guids": [], "what": 1}]]},
                {"format": "com-guid-apis", "version": 1, "apis": [["X", "", {"out": 99}]]},
                {"format": "com-guid-apis", "version": 1, "apis": [["X", "", {"returns": "not a name"}]]},
                {"format": "com-guid-apis", "version": 1, "apis": [["X"]]}):
        broken = ApiCatalog.from_document(bad)
        assert "CoCreateInstance" in broken and "X" not in broken and broken.error  # hand-written ones remain

    def failing():
        raise OSError("gone")

    assert ApiCatalog(failing).error == "gone" and len(ApiCatalog(failing)) == len(HANDWRITTEN_SPECS)
    unloaded = ApiCatalog()
    assert len(unloaded) == len(HANDWRITTEN_SPECS)


# --------------------------------------------------------------------------- names and ordinals


@pytest.mark.parametrize("raw, module, expected", [
    ("Ordinal_OLEAUT32_162", None, "LoadRegTypeLib"), ("Ordinal_oleaut32.dll_35", None, "GetActiveObject"),
    ("oleaut32.dll!Ordinal_161", None, "LoadTypeLib"), ("OLEAUT32!#183", None, "LoadTypeLibEx"),
    ("#164", "OLEAUT32.dll", "QueryPathOfRegTypeLib"), ("Ordinal_200", "oleaut32", "GetErrorInfo"),
    ("#164", None, None), ("Ordinal_KERNEL32_162", None, None), ("Ordinal_OLEAUT32_9999", None, None),
    ("__imp_Ordinal_OLEAUT32_33", None, "RegisterActiveObject"), ("SHCreateItemFromParsingName", None,
                                                                  "SHCreateItemFromParsingName"),
    ("_MFGetService@16", None, "MFGetService"), ("D3D12CreateDevice", 5, "D3D12CreateDevice"),
])
def test_normalize_api_name_with_ordinals(raw, module, expected):
    assert normalize_api_name(raw, module) == expected


def test_ordinal_table_only_names_known_apis():
    assert all(name in API_SPECS for name in OLEAUT32_ORDINALS.values())
    assert OLEAUT32_ORDINALS[162] == "LoadRegTypeLib" and OLEAUT32_ORDINALS[35] == "GetActiveObject"


# --------------------------------------------------------------------------- arguments


def test_arg_kinds():
    assert Arg.field("this", 0x10) == Arg(ARG_FIELD, 0x10, "this")
    assert Arg.param(2, "arg3") == Arg(ARG_PARAM, 2, "arg3")
    stack = Arg.address_of("v", 8, guid=CLSID_LOCATOR, text="t")
    assert stack.guid == CLSID_LOCATOR and stack.text == "t" and stack.value == 8
    with pytest.raises(TypeError):
        Arg.address_of("v", guid="{4590F811-1D3A-11D0-891F-00AA004B2E24}")
    with pytest.raises(ValueError):
        CallSite(1, "X", (), multi_qi=[Arg.other()] * (MAX_MULTI_QI + 1))
    with pytest.raises(ValueError):
        CallSite(1, "X", (), multi_qi=[5])


def test_guid_arguments_on_the_stack():
    site = CallSite(1, "CoCreateInstance", (Arg.address_of("c", guid=CLSID_LOCATOR, text="from a string"),
                                            Arg.const(0), Arg.const(1), Arg.address_of("i", guid=IID_LOCATOR),
                                            Arg.address_of("out")))
    call = resolve_call(site, read, database())
    assert call.clsid.info.symbol == "CLSID_WbemLocator" and call.clsid.local == "c" and call.clsid.address is None
    assert call.clsid.text is None  # the source string is dropped once the GUID is known
    assert [g.symbol for g in call.local_guids()] == ["CLSID_WbemLocator", "IID_IWbemLocator"]
    assert list(call.resolved_guids()) == [] and call.interface == "IWbemLocator"
    unknown = GUID.from_string("{11112222-3333-4444-8555-666677778888}")
    site = CallSite(2, "CoCreateInstance", (Arg.address_of("c", guid=unknown, text="{...}"),) + site.args[1:])
    assert resolve_call(site, read, database()).clsid.text == "{...}"
    nulled = CallSite(3, "CoCreateInstance", (Arg.address_of("c", guid=NULL_GUID),) + site.args[1:])
    null = resolve_call(nulled, read, database()).clsid
    assert null.guid == NULL_GUID and null.symbol == "CLSID_NULL" and null.info is None


def test_progid_arguments():
    site = CallSite(1, "CoCreateInstance", (Arg.address_of("c", progid="wscript.shell"), Arg.const(0),
                                            Arg.const(1), Arg.const(0x1020), Arg.address_of("out")))
    call = resolve_call(site, read, database())
    assert call.clsid.guid == SHELL and call.clsid.info.symbol == "CLSID_WshShell" and call.clsid.resolved
    other = CallSite(1, "CoCreateInstance", (Arg.address_of("c", progid="Not.Known"),) + site.args[1:])
    unknown = resolve_call(other, read, database()).clsid
    assert unknown.guid is None and unknown.progid == "Not.Known" and unknown.resolved and unknown.symbol is None


def test_text_arguments():
    db = database()
    moniker = resolve_call(CallSite(1, "CoGetObject", (Arg.const(0x2300), Arg.const(0), Arg.const(0x1020),
                                                       Arg.address_of("o"))), read, db, read_text=text)
    assert moniker.clsid.info.symbol == "CLSID_WbemLocator" and moniker.clsid.text == TEXT[0x2300]
    assert moniker.interface == "IDispatch"
    produced = resolve_call(CallSite(2, "CLSIDFromString", (Arg.const(0x2000), Arg.address_of("c"))), read, db,
                            read_text=text)
    assert produced.produced.info.symbol == "CLSID_WbemLocator" and produced.produced.local == "c"
    progid = resolve_call(CallSite(3, "CLSIDFromProgID", (Arg.const(0x2100), Arg.address_of("c"))), read, db,
                          read_text=text)
    assert progid.clsid.progid == "WScript.Shell" and progid.produced.guid == SHELL
    bad = resolve_call(CallSite(4, "CLSIDFromProgID", (Arg.const(0x2400), Arg.address_of("c"))), read, db,
                       read_text=text)
    assert bad.clsid.guid is None and bad.clsid.progid is None and bad.clsid.text == "bad progid!"
    nothing = resolve_call(CallSite(5, "CLSIDFromString", (Arg.const(0x2200), Arg.address_of("c"))), read, db,
                           read_text=text)
    assert nothing.clsid.guid is None and nothing.produced.guid is None
    for args, reader in (((Arg.const(0x9999), Arg.address_of("c")), text), ((Arg.other(),), text),
                         ((Arg.const(0x2000),), None), ((Arg.const(-5),), text)):
        call = resolve_call(CallSite(6, "CLSIDFromString", args), read, db, read_text=reader)
        assert call.produced is None

    def broken(address):
        raise ParseError("unreadable")

    assert resolve_call(CallSite(7, "CLSIDFromString", (Arg.const(0x2000),)), read, db, read_text=broken).produced is None


def test_service_ids_and_plain_guids():
    db = database()
    call = resolve_call(CallSite(1, "IUnknown_QueryService", (Arg.other(), Arg.const(0x1030), Arg.const(0x1020),
                                                              Arg.address_of("o"))), read, db)
    assert call.service.info.symbol == "SID_STopLevelBrowser" and call.interface == "IDispatch"
    assert lookup_role(db, SID_BROWSER, ROLE_SID).symbol == "SID_STopLevelBrowser"
    iid_only = GUIDDatabase([(IID_LOCATOR, GUIDInfo("IWbemLocator", "IID"))])
    assert lookup_role(iid_only, IID_LOCATOR, ROLE_SID).symbol == "IID_IWbemLocator"
    other = GUIDDatabase([(IID_LOCATOR, GUIDInfo("GUID_Thing", "GUID"))])
    assert lookup_role(other, IID_LOCATOR, ROLE_SID).symbol == "GUID_Thing"
    assert lookup_role(other, IID_LOCATOR, "GUID").symbol == "GUID_Thing"
    assert lookup_role(db, CLSID_LOCATOR, "GUID").symbol == "CLSID_WbemLocator"  # the primary name
    assert lookup_role(db, NULL_GUID, "GUID") is None


def test_extra_outputs_and_multi_qi():
    spec = ApiSpec("Open", iid=0, out=1, extra_outs=((2, "IBindCtx"),), multi_qi=(3, 4))
    site = CallSite(1, "Open", (Arg.const(0x1020), Arg.address_of("a"), Arg.address_of("b"), Arg.const(2),
                                Arg.address_of("m")), multi_qi=(Arg.const(0x1010), Arg.other()))
    call = resolve_call(site, read, database(), spec=spec)
    assert call.outputs == (CallOutput(Arg.address_of("a"), 1, "IDispatch", True),
                            CallOutput(Arg.address_of("b"), 2, "IBindCtx", False))
    assert [(g.symbol, g.element) for g in call.multi_qi] == [("IID_IWbemLocator", 0), (None, 1)]
    assert [g.symbol for g in call.resolved_guids()] == ["IID_IDispatch", "IID_IWbemLocator"]
    params = CallSite(2, "Open", (Arg.const(0x1020), Arg.param(1), Arg.other()))
    assert resolve_call(params, read, database(), spec=spec).outputs == ()


def test_catalog_names_the_interface_of_duplicate_iids():
    db = database()
    duplicate = KNOWN_VTABLES.name_for_iid(GUID.from_string("{46EB5926-582E-4017-9FDF-E8998DAA0950}"))
    assert duplicate in KNOWN_VTABLES  # IImageList of comctl32 (another IImageList exists in MMC)
    db.add(GUID.from_string("{46EB5926-582E-4017-9FDF-E8998DAA0950}"), GUIDInfo("IImageList", "IID"))
    memory = {0x3000: GUID.from_string("{46EB5926-582E-4017-9FDF-E8998DAA0950}")}
    call = resolve_call(CallSite(1, "CoCreateInstance", (Arg.const(0), Arg.const(0), Arg.const(1), Arg.const(0x3000),
                                                         Arg.address_of("o"))), memory.get, db)
    assert call.interface == duplicate


# --------------------------------------------------------------------------- methods and wrappers


def test_role_of_parameter():
    assert role_of_parameter("REFGUID", "guidService") == ROLE_SID and role_of_parameter("REFIID", "sid") == ROLE_SID
    assert role_of_parameter("REFCLSID", "x") == "CLSID" and role_of_parameter("REFGUID", "rclsid") == "CLSID"
    assert role_of_parameter("REFIID", "x") == "IID" and role_of_parameter("REFGUID", "iidOther") == "IID"
    assert role_of_parameter("REFGUID", "rguidFolder") == "GUID"


def test_method_specs():
    unknown = KNOWN_VTABLES["IUnknown"]
    assert method_spec(unknown, unknown.methods[0]) is HANDWRITTEN_SPECS[QUERY_INTERFACE]
    assert method_spec(unknown, unknown.methods[2]) is None  # Release
    locator = KNOWN_VTABLES["IWbemLocator"]
    connect = method_spec(locator, locator.method("ConnectServer"))
    assert (connect.name, connect.out, connect.out_interface, connect.kind) == (
        "IWbemLocator::ConnectServer", 8, "IWbemServices", KIND_METHOD)
    assert connect.argument_name(8) == "ppNamespace" and connect.argument_name(0) == "This"
    assert connect.argument_name(9) == "arg 9" and ApiSpec("X").argument_name(2) == "arg 2"
    with pytest.raises(ValueError):
        ApiSpec("X", names=("ok", "not ok"))
    services = KNOWN_VTABLES["IWbemServices"]
    get_object = method_spec(services, services.method("GetObject"))
    assert (get_object.out, get_object.out_interface, get_object.extra_outs) == (
        4, "IWbemClassObject", ((5, "IWbemCallResult"),))
    factory = KNOWN_VTABLES["IClassFactory"]
    create = method_spec(factory, factory.method("CreateInstance"))
    assert (create.iid, create.out, create.out_interface) == (2, 3, None)
    provider = KNOWN_VTABLES["IServiceProvider"]
    query = method_spec(provider, provider.method("QueryService"))
    assert (query.service, query.iid, query.out) == (1, 2, 3)
    custom = InterfaceVTable("ICustom", (VTableMethod(0, "Take", "HRESULT", (("REFIID", "riidA"), ("REFIID", "riidB"),
                                                                              ("REFGUID", "rguid")), ("k", "k", "k")),))
    taken = method_spec(custom, custom.methods[0], interfaces=set())
    assert (taken.iid, taken.extra_guids) == (1, (("IID", 2), ("GUID", 3)))


def test_derive_wrapper_spec():
    db = database()
    inner = resolve_call(CallSite(1, "CoCreateInstance", (Arg.param(0), Arg.const(0), Arg.const(1), Arg.param(1),
                                                          Arg.param(2)), "Wrapper"), read, db)
    derived = derive_wrapper_spec(inner, "Wrapper")
    assert (derived.clsid, derived.iid, derived.out, derived.wraps) == (0, 1, 2, "CoCreateInstance")
    fixed = resolve_call(CallSite(2, "CoCreateInstance", (Arg.const(0x1000), Arg.const(0), Arg.const(1),
                                                          Arg.const(0x1010), Arg.param(0))), read, db)
    locator = derive_wrapper_spec(fixed, "CreateLocator")
    assert (locator.out, locator.iid, locator.out_interface) == (0, None, "IWbemLocator")
    assert derive_wrapper_spec(resolve_call(CallSite(3, "CoCreateInstance", (Arg.const(0x1000), Arg.const(0),
                                                                             Arg.const(1), Arg.const(0x1010),
                                                                             Arg.address_of("v"))), read, db),
                               "NotAWrapper") is None
    twice = resolve_call(CallSite(4, "CoCreateInstance", (Arg.param(0), Arg.const(0), Arg.const(1), Arg.param(0),
                                                          Arg.param(1))), read, db)
    assert derive_wrapper_spec(twice, "Odd") is None  # one parameter in two roles
    service = resolve_call(CallSite(5, "IUnknown_QueryService", (Arg.other(), Arg.param(0), Arg.param(1),
                                                                 Arg.param(2))), read, db)
    assert derive_wrapper_spec(service, "Qs").service == 0
    short = ComCall(CallSite(6, "X", ()), ApiSpec("X", clsid=4), ())
    assert derive_wrapper_spec(short, "Short") is None


def test_choose_variable_interface():
    derives = KNOWN_VTABLES.derives_from
    assert choose_variable_interface([], derives) == (None, "")
    assert choose_variable_interface(["IDispatch", "IDispatch", ""], derives) == ("IDispatch", "")
    assert choose_variable_interface(["IUnknown", "IDispatch"], derives) == ("IDispatch", "also receives IUnknown")
    assert choose_variable_interface(["ITaskService", "IUnknown", "IDispatch"], derives)[0] == "ITaskService"
    chosen, note = choose_variable_interface(["IWbemLocator", "IDispatch"], derives)
    assert chosen is None and note == "conflicting interfaces IWbemLocator / IDispatch; not typed"


def test_compare_spec_kind():
    assert ApiSpec("rclsid", kind=KIND_COMPARE).kind == KIND_COMPARE
    arg = GuidArg("CLSID", 0, 0x10, CLSID_LOCATOR)
    assert arg.resolved and not GuidArg("CLSID", 0).resolved


# --------------------------------------------------------------------------- return values and plain GUID APIs


def test_interfaces_returned_as_values():
    spec = ApiSpec("MakeStream", returns="IStream")
    assert spec.primary_output == RETURN_INDEX and spec.argument_name(RETURN_INDEX) == "return value"
    stored = resolve_call(CallSite(1, "MakeStream", (Arg.const(0),), result=Arg.result("rax")), read, database(),
                          spec=spec)
    assert stored.outputs == (CallOutput(Arg.result("rax"), RETURN_INDEX, "IStream", True),)
    assert stored.out == Arg.result("rax") and stored.interface == "IStream"
    dropped = resolve_call(CallSite(2, "MakeStream", ()), read, database(), spec=spec)
    assert dropped.outputs == () and dropped.out is None and dropped.interface == "IStream"
    both = ApiSpec("Both", iid=0, out=1, returns="IBindCtx")  # the out-pointer stays the primary output
    call = resolve_call(CallSite(3, "Both", (Arg.const(0x1020), Arg.address_of("o")), result=Arg.result("r")), read,
                        database(), spec=both)
    assert both.primary_output == 1 and call.interface == "IDispatch"
    assert [(o.index, o.interface, o.primary) for o in call.outputs] == [(1, "IDispatch", True),
                                                                         (RETURN_INDEX, "IBindCtx", False)]
    assert ApiSpec("Nothing").primary_output is None


def test_result_arguments_are_validated():
    assert Arg.result("rax") == Arg(ARG_RESULT, 0, "rax")
    with pytest.raises(TypeError):
        CallSite(1, "X", (), result=Arg.address_of("v"))
    with pytest.raises(TypeError):
        CallSite(1, "X", (), result="rax")
    with pytest.raises(ValueError):
        ApiSpec("X", returns="1bad")


def test_plain_guid_specs():
    plain = ApiSpec("GetFolder", extra_guids=(("GUID", 0),))
    assert plain.plain_guids_only
    assert not ApiSpec("X", iid=0).plain_guids_only and not ApiSpec("X").plain_guids_only
    assert not ApiSpec("X", extra_guids=(("GUID", 0),), out=1, out_interface="IStream").plain_guids_only
    assert not ApiSpec("X", extra_guids=(("GUID", 0),), returns="IStream").plain_guids_only
    assert API_SPECS["SHGetKnownFolderPath"].plain_guids_only
    known = resolve_call(CallSite(1, "GetFolder", (Arg.const(0x1030),)), read, database(), spec=plain)
    assert known.guids[0].symbol == "SID_STopLevelBrowser"
    unknown = resolve_call(CallSite(1, "GetFolder", (Arg.const(0x1040),)), lambda a: GUID.from_string(
        "{11112222-3333-4444-8555-666677778888}"), database(), spec=plain)
    assert unknown.guids[0].symbol == "GUID_11112222_3333_4444_8555_666677778888"
    assert resolve_call(CallSite(1, "GetFolder", (Arg.other(),)), read, database(), spec=plain) is None


def test_generated_return_value_specs():
    assert API_SPECS["SHCreateMemStream"].returns == "IStream" and API_SPECS["SHCreateMemStream"].out is None
    assert API_SPECS["SHOpenRegStreamW"].returns == "IStream"
    assert API_SPECS["SHGetKnownFolderPath"].guid_args() == (("GUID", 0),)


def test_iid_null_naming():
    from com_guid.core.naming import call_comment, local_guid_name
    null = GuidArg("IID", 2, 0x1050, NULL_GUID)
    assert null.is_null and null.symbol == "IID_NULL" and not GuidArg("IID", 2).is_null
    assert local_guid_name(GuidArg("IID", 1, None, NULL_GUID, local="v")) == "iid_NULL"
    spec = ApiSpec("IDispatch::Invoke", iid=2, kind=KIND_METHOD)
    call = ComCall(CallSite(1, spec.name, ()), spec, (null,))
    assert call_comment(call) == "[com-guid] IDispatch::Invoke(IID_NULL)"
    texted = ComCall(CallSite(1, "X", ()), ApiSpec("X", iid=0),
                     (GuidArg("IID", 0, None, NULL_GUID, text="{00000000-0000-0000-0000-000000000000}"),))
    assert call_comment(texted) == '[com-guid] X("{00000000-0000-0000-0000-000000000000}" = IID_NULL)'
    qi = resolve_call(CallSite(1, QUERY_INTERFACE, (Arg.other(), Arg.const(0x1050), Arg.address_of("o"))),
                      lambda a: NULL_GUID, database())
    assert qi is None  # QueryInterface for IID_NULL is no real call


def test_a_null_text_argument_is_not_read():
    asked = []

    def anything(address):  # a view mapped at 0 would have text there
        asked.append(address)
        return "{4590F811-1D3A-11D0-891F-00AA004B2E24}"

    db = database()
    for api, args in (("CLSIDFromString", (Arg.const(0), Arg.address_of("c"))),
                      ("CLSIDFromProgID", (Arg.const(0), Arg.address_of("c"))),
                      ("CoGetObject", (Arg.const(0), Arg.const(0), Arg.const(0x1020), Arg.address_of("o")))):
        call = resolve_call(CallSite(1, api, args), read, db, read_text=anything)
        assert call.produced is None or call.produced.guid is None
        assert call.clsid is None or call.clsid.guid is None
    assert asked == []  # 0 is a NULL pointer, never the address of a string
