"""Symbol and variable names, comments, and the merge of scan matches with call arguments."""

import pytest

from com_guid.core.comcalls import QUERY_INTERFACE, Arg, CallSite, resolve_call
from com_guid.core.database import GUIDDatabase, GUIDInfo, GuidMatch
from com_guid.core.guid import GUID
from com_guid.core.naming import (COMMENT_PREFIX, MAX_VARIABLE_NAME, GuidAnnotation, call_comment, guid_comment,
                                  guid_symbol, merge_comment, plan_guid_annotations, strip_comment, unique_name,
                                  variable_name)

CLSID = GUID.from_string("{4590F811-1D3A-11D0-891F-00AA004B2E24}")
IID = GUID.from_string("{DC12A687-737F-11CF-884D-00AA004B2E24}")
MEDIA = GUID.from_string("{56A868B1-0AD4-11CE-B03A-0020AF0BA770}")
UNKNOWN = GUID.from_string("{12345678-9ABC-4DEF-8123-456789ABCDEF}")
MEMORY = {0x10: CLSID, 0x20: IID, 0x30: MEDIA, 0x40: UNKNOWN}


def database():
    db = GUIDDatabase()
    db.add(CLSID, GUIDInfo("WbemLocator", "CLSID"))
    db.add(IID, GUIDInfo("IWbemLocator", "IID"))
    db.add(MEDIA, GUIDInfo("IMediaControl", "IID"))
    db.add(MEDIA, GUIDInfo("QuartzNetTypeLib", "LIBID"))
    return db


def resolved(api, args, address=0x1000):
    return resolve_call(CallSite(address, api, tuple(args)), MEMORY.get, database())


def co_create(clsid, iid, address=0x1000):
    return resolved("CoCreateInstance", [Arg.const(clsid), Arg.const(0), Arg.const(1), Arg.const(iid),
                                         Arg.address_of("v")], address)


def match(address, guid):
    names = database().lookup_all(guid)
    return GuidMatch(address, guid, names[0], names)


# --------------------------------------------------------------------------- names


def test_guid_symbol():
    assert guid_symbol(IID, GUIDInfo("IWbemLocator", "IID"), "IID") == "IID_IWbemLocator"
    assert guid_symbol(UNKNOWN, None, "CLSID") == "CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF"


def test_unique_name():
    assert unique_name("IID_IUnknown", 0x10, None) == "IID_IUnknown"
    assert unique_name("IID_IUnknown", 0x10, 0x10) == "IID_IUnknown"
    assert unique_name("IID_IUnknown", 0x1400030a0, 0x10) == "IID_IUnknown_1400030a0"


@pytest.mark.parametrize("interface, expected", [
    ("IWbemLocator", "pWbemLocator"), ("IUnknown", "pUnknown"), ("ITaskService", "pTaskService"),
    ("Iterator", "pIterator"), ("IX", "pX"), ("I", "pI"), ("x", "pX"), ("_hidden", "p_hidden"),
    ("bad name", "pInterface"), ("", "pInterface"), ("I" + "A" * 200, "pInterface"),
    ("I" + "A" * 119, "p" + "A" * (MAX_VARIABLE_NAME - 1)),
])
def test_variable_name(interface, expected):
    name = variable_name(interface)
    assert name == expected and name.isidentifier() and len(name) <= MAX_VARIABLE_NAME


# --------------------------------------------------------------------------- comments


def test_guid_comment():
    names = database().lookup_all(MEDIA)
    assert guid_comment(MEDIA, names) == (f"{COMMENT_PREFIX} {{56A868B1-0AD4-11CE-B03A-0020AF0BA770}} "
                                          "IID_IMediaControl (also LIBID_QuartzNetTypeLib)")
    assert guid_comment(UNKNOWN, ()) == f"{COMMENT_PREFIX} {{12345678-9ABC-4DEF-8123-456789ABCDEF}}"
    many = tuple(GUIDInfo(f"N{i}", "IID") for i in range(8))
    assert guid_comment(UNKNOWN, many).endswith("(also IID_N1, IID_N2, IID_N3, IID_N4, ...)")


def test_call_comment_variants():
    known = co_create(0x10, 0x20)
    assert call_comment(known, "IWbemLocator") == (
        f"{COMMENT_PREFIX} CoCreateInstance(CLSID_WbemLocator, IID_IWbemLocator) -> IWbemLocator*")
    assert call_comment(known) == f"{COMMENT_PREFIX} CoCreateInstance(CLSID_WbemLocator, IID_IWbemLocator) -> IWbemLocator"
    unknown = co_create(0x40, 0x99)
    assert call_comment(unknown) == (f"{COMMENT_PREFIX} CoCreateInstance(CLSID {{12345678-9ABC-4DEF-8123-456789ABCDEF}}"
                                     " (unknown), IID ?)")


def test_merge_and_strip_comment():
    line = f"{COMMENT_PREFIX} new"
    assert merge_comment(None, line) == line
    assert merge_comment("", line) == line
    assert merge_comment("user text", line) == f"user text\n{line}"
    assert merge_comment(f"user text\n{COMMENT_PREFIX} old\n\n", line) == f"user text\n{line}"
    assert merge_comment(f"{COMMENT_PREFIX} old", line) == line
    assert strip_comment(f"a\n{COMMENT_PREFIX} x\nb") == "a\nb"
    assert strip_comment(None) == ""


# --------------------------------------------------------------------------- planning


def test_scan_matches_and_call_arguments_merge_per_address():
    calls = [co_create(0x10, 0x20)]
    plan = plan_guid_annotations([match(0x10, CLSID), match(0x20, IID)], calls)
    assert [(a.address, a.symbol, a.role, a.sources) for a in plan] == [
        (0x10, "CLSID_WbemLocator", "CLSID", ("scan", "call")), (0x20, "IID_IWbemLocator", "IID", ("scan", "call"))]


def test_role_specific_name_wins_over_the_primary_name():
    load = resolved("LoadRegTypeLib", [Arg.const(0x30), Arg.const(1), Arg.const(0), Arg.const(0), Arg.address_of("t")])
    plan = plan_guid_annotations([match(0x30, MEDIA)], [load])
    assert plan[0].symbol == "LIBID_QuartzNetTypeLib" and plan[0].role == "LIBID"
    assert [n.symbol for n in plan[0].names] == ["LIBID_QuartzNetTypeLib", "IID_IMediaControl"]
    assert plan[0].sources == ("scan", "call")
    # Without the call the primary (IID) name is used.
    assert plan_guid_annotations([match(0x30, MEDIA)], [])[0].symbol == "IID_IMediaControl"


def test_unknown_call_guids_are_named_only_when_asked():
    calls = [co_create(0x40, 0x40)]
    named = plan_guid_annotations([], calls)
    assert [(a.symbol, a.known, a.sources) for a in named] == [
        ("CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF", False, ("call",))]
    assert plan_guid_annotations([], calls, name_unknown=False) == []


def test_first_call_decides_conflicting_roles():
    as_clsid = co_create(0x40, 0x99, address=0x100)
    as_iid = co_create(0x99, 0x40, address=0x200)
    plan = plan_guid_annotations([], [as_iid, as_clsid])  # given out of order on purpose
    assert [(a.address, a.role) for a in plan] == [(0x40, "CLSID")]
    known_first = resolved("LoadRegTypeLib", [Arg.const(0x30)] + [Arg.const(0)] * 3 + [Arg.address_of("t")], 0x100)
    as_iid_later = co_create(0x99, 0x30, address=0x200)
    plan = plan_guid_annotations([match(0x30, MEDIA)], [as_iid_later, known_first])
    assert plan[0].symbol == "LIBID_QuartzNetTypeLib"


def test_known_name_from_a_call_replaces_an_unknown_name():
    unknown_first = co_create(0x20, 0x99, address=0x100)  # IID_IWbemLocator used as a CLSID: no CLSID name
    known_later = co_create(0x99, 0x20, address=0x200)
    plan = plan_guid_annotations([], [unknown_first, known_later])
    assert [(a.symbol, a.known, a.role) for a in plan] == [("IID_IWbemLocator", True, "IID")]


def test_different_guid_read_at_a_scanned_address_is_ignored():
    call = co_create(0x10, 0x20)
    stale = GuidMatch(0x10, UNKNOWN, GUIDInfo("Stale", "CLSID"))
    plan = plan_guid_annotations([stale], [call])
    assert plan[0].symbol == "CLSID_Stale" and plan[0].sources == ("scan",)


def test_query_interface_arguments_are_planned_too():
    qi = resolve_call(CallSite(0x300, QUERY_INTERFACE, (Arg.other(), Arg.const(0x20), Arg.address_of("o"))),
                      MEMORY.get, database())
    assert [a.symbol for a in plan_guid_annotations([], [qi])] == ["IID_IWbemLocator"]


def test_annotation_defaults():
    annotation = GuidAnnotation(1, CLSID, "CLSID", "CLSID_WbemLocator", True)
    assert annotation.names == () and annotation.sources == ()


# --------------------------------------------------------------------------- types, local names, richer comments


def test_guid_types_for_roles_and_sizes():
    from com_guid.core.naming import ROLE_PKEY, guid_type_for_role

    assert [guid_type_for_role(r) for r in ("IID", "CLSID", "LIBID", "SID", "GUID", ROLE_PKEY)] == [
        "IID", "CLSID", "GUID", "GUID", "GUID", "PROPERTYKEY"]
    plain = GuidAnnotation(0, CLSID, "CLSID", "CLSID_WbemLocator", True)
    key = GuidAnnotation(0, CLSID, ROLE_PKEY, "PKEY_Title", True, property_key=(2, "PKEY_Title"))
    assert (plain.size, plain.type_name, key.size, key.type_name) == (16, "CLSID", 20, "PROPERTYKEY")


def test_local_guid_names():
    from com_guid.core.comcalls import GuidArg
    from com_guid.core.naming import local_guid_name

    assert local_guid_name(GuidArg("CLSID", 0, None, CLSID, GUIDInfo("WbemLocator", "CLSID"))) == "clsid_WbemLocator"
    assert local_guid_name(GuidArg("IID", 0, None, IID, GUIDInfo("IWbemLocator", "IID"))) == "iid_IWbemLocator"
    assert local_guid_name(GuidArg("SID", 0, None, IID, GUIDInfo("SID_STopLevelBrowser", "GUID"))) == \
        "sid_STopLevelBrowser"
    assert local_guid_name(GuidArg("CLSID", 0, progid="WScript.Shell.1")) == "clsid_WScript_Shell_1"
    assert local_guid_name(GuidArg("CLSID", 0, progid="...")) == "clsid_progid"
    assert local_guid_name(GuidArg("IID", 0, None, UNKNOWN)) == "iid_12345678_9ABC_4DEF_8123_456789ABCDEF"
    assert local_guid_name(GuidArg("IID", 0)) == "iid_unknown"
    long = GuidArg("CLSID", 0, None, CLSID, GUIDInfo("X" * 120, "CLSID"))
    assert len(local_guid_name(long)) == MAX_VARIABLE_NAME


def test_property_key_and_string_comments():
    from com_guid.core.naming import string_comment

    names = (GUIDInfo("FMTID_SummaryInformation", "GUID"),)
    assert guid_comment(CLSID, names, (2, "PKEY_Title")) == (
        f"{COMMENT_PREFIX} PKEY_Title = {CLSID}, 2 (format ID FMTID_SummaryInformation)")
    assert guid_comment(CLSID, (GUIDInfo("PKEY_Title", "GUID"),), (2, "PKEY_Title")) == \
        f"{COMMENT_PREFIX} PKEY_Title = {CLSID}, 2"
    assert string_comment(["CLSID_CMSTPLUA", "IID_ICMLuaUtil"]) == \
        f"{COMMENT_PREFIX} CLSID_CMSTPLUA, IID_ICMLuaUtil in string"


def test_call_comments_describe_every_output():
    from com_guid.core.naming import OutputResult

    call = co_create(0x10, 0x20)
    typed = OutputResult(4, "IWbemLocator", "IWbemLocator", "known", "p")
    assert call_comment(call, outputs=[typed]).endswith("-> IWbemLocator*")
    fallback = OutputResult(4, "IShellLinkW", "IUnknown", "fallback", "p")
    assert call_comment(call, outputs=[fallback]).endswith("-> IShellLinkW (typed as IUnknown*)")
    unknown_fallback = OutputResult(4, None, "IUnknown", "fallback", "p")
    assert call_comment(call, outputs=[unknown_fallback]).endswith("-> IUnknown*")
    untyped = OutputResult(4, "IWbemLocator", note="user-defined variable kept")
    assert call_comment(call, outputs=[untyped]).endswith("-> IWbemLocator (not typed: user-defined variable kept)")
    nothing = OutputResult(4)
    assert call_comment(call, outputs=[nothing]).endswith("-> ?")
    two = [OutputResult(4, "IWbemClassObject", "IWbemClassObject", "known", label="ppObject"),
           OutputResult(5, "IWbemCallResult", note="out-pointer is not the address of a variable")]
    assert call_comment(call, outputs=two).endswith(
        "-> ppObject: IWbemClassObject*, arg 5: IWbemCallResult (not typed: out-pointer is not the address of a "
        "variable)")


def test_call_comments_for_text_progids_and_extras():
    from com_guid.core.comcalls import ApiSpec, ComCall, GuidArg, KIND_COMPARE

    site = CallSite(1, "X", ())
    text = GuidArg("CLSID", 0, None, CLSID, GUIDInfo("WbemLocator", "CLSID"), "new:{" + "x" * 120 + "}")
    no_guid = GuidArg("CLSID", 0, text="no GUID here")
    unknown_text = GuidArg("CLSID", 0, None, UNKNOWN, None, "{12345678-9ABC-4DEF-8123-456789ABCDEF}")
    progid = GuidArg("CLSID", 0, None, CLSID, GUIDInfo("WbemLocator", "CLSID"), progid="Wbem.Locator")
    unnamed_progid = GuidArg("CLSID", 0, None, UNKNOWN, None, progid="Some.Thing")
    unknown_progid = GuidArg("CLSID", 0, progid="Other.Thing")
    call = ComCall(site, ApiSpec("Mk"), (text, no_guid, unknown_text, progid, unnamed_progid, unknown_progid))
    comment = call_comment(call)
    assert comment.startswith(f'{COMMENT_PREFIX} Mk("new:{{' + "x" * 88 + '..." = CLSID_WbemLocator, '
                              '"no GUID here" (no GUID in it), ')
    assert '"{12345678-9ABC-4DEF-8123-456789ABCDEF}" = CLSID {12345678-9ABC-4DEF-8123-456789ABCDEF} (unknown)' in comment
    assert 'ProgID "Wbem.Locator" = CLSID_WbemLocator, ProgID "Some.Thing" = {12345678-' in comment
    assert comment.endswith('ProgID "Other.Thing" = CLSID unknown)')
    elements = (GuidArg("IID", 5, 0x20, IID, GUIDInfo("IWbemLocator", "IID")), GuidArg("IID", 5, 0x30, MEDIA,
                                                                                      GUIDInfo("Quartz", "LIBID")),
                GuidArg("IID", 5))
    produced = GuidArg("CLSID", 1, None, CLSID, GUIDInfo("WbemLocator", "CLSID"))
    extras = ComCall(site, ApiSpec("Wrap", wraps="CoCreateInstanceEx"), (), multi_qi=elements, produced=produced)
    assert call_comment(extras) == (f"{COMMENT_PREFIX} Wrap() -> MULTI_QI[3]: IWbemLocator, LIBID_Quartz, IID ? -> "
                                    "CLSID_WbemLocator (wraps CoCreateInstanceEx)")
    unnamed = ComCall(site, ApiSpec("P"), (), produced=GuidArg("CLSID", 1, None, UNKNOWN))
    assert call_comment(unnamed).endswith("-> CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF")
    compare = ComCall(site, ApiSpec("rclsid", kind=KIND_COMPARE), (produced,))
    assert call_comment(compare) == f"{COMMENT_PREFIX} rclsid == CLSID_WbemLocator"
    assert call_comment(ComCall(site, ApiSpec("riid", kind=KIND_COMPARE), ())) == f"{COMMENT_PREFIX} riid == ?"


def test_planning_keeps_property_key_matches():
    from com_guid.core.naming import ROLE_PKEY

    names = (GUIDInfo("WbemLocator", "CLSID"),)
    key = GuidMatch(0x10, CLSID, names[0], names, (2, "PKEY_Title"))
    planned = plan_guid_annotations([key], [co_create(0x10, 0x20)])
    first = planned[0]
    assert (first.symbol, first.role, first.property_key, first.sources) == ("PKEY_Title", ROLE_PKEY,
                                                                              (2, "PKEY_Title"), ("scan", "call"))
