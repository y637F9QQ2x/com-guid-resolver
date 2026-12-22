"""Markdown and plain-text reports."""

import re

from com_guid.core.comcalls import ApiSpec, Arg, CallSite, ComCall, GuidArg, resolve_call
from com_guid.core.database import GUIDDatabase, GUIDInfo
from com_guid.core.guid import GUID
from com_guid.core.naming import GuidAnnotation
from com_guid.core.naming import OutputResult
from com_guid.core.report import (MAX_REPORT_ROWS, AnnotationResult, AppliedCall, StringGuid, address_link,
                                  database_markdown, results_markdown, results_plaintext, search_markdown)

CLSID = GUID.from_string("{4590F811-1D3A-11D0-891F-00AA004B2E24}")
IID = GUID.from_string("{DC12A687-737F-11CF-884D-00AA004B2E24}")


def database():
    db = GUIDDatabase(source="test | db")
    db.add(CLSID, GUIDInfo("WbemLocator", "CLSID"))
    db.add(IID, GUIDInfo("IWbemLocator", "IID"))
    db.add(IID, GUIDInfo("Other", "LIBID"))
    return db


def sample_call(function="main"):
    memory = {0x10: CLSID, 0x20: IID}
    site = CallSite(0x401000, "CoCreateInstance", (Arg.const(0x10), Arg.const(0), Arg.const(1), Arg.const(0x20),
                                                   Arg.address_of("v")), function)
    return resolve_call(site, memory.get, database())


def annotations():
    return [GuidAnnotation(0x10, CLSID, "CLSID", "CLSID_WbemLocator", True, (GUIDInfo("WbemLocator", "CLSID"),),
                           ("scan", "call")),
            GuidAnnotation(0x20, IID, "IID", "IID_IWbemLocator", True,
                           (GUIDInfo("IWbemLocator", "IID"), GUIDInfo("Other", "LIBID")), ("scan",)),
            GuidAnnotation(0x30, GUID.from_string("{12345678-9ABC-4DEF-8123-456789ABCDEF}"), "IID",
                           "IID_12345678_9ABC_4DEF_8123_456789ABCDEF", False, (), ("call",))]


def test_markdown_report_lists_guids_calls_and_counts():
    calls = [AppliedCall(sample_call(), "IWbemLocator", "known", "pWbemLocator")]
    text = results_markdown("COM GUID Resolver: a.exe", context=["Database: x"], annotations=annotations(),
                            calls=calls, counts={"variables typed": 1})
    assert text.startswith("# COM GUID Resolver: a.exe\n")
    assert "- Database: x" in text and "| variables typed | 1 |" in text
    assert ("| [0x10](binaryninja://?expr=0x10) | {4590F811-1D3A-11D0-891F-00AA004B2E24} | CLSID_WbemLocator | CLSID | "
            "scan, call |  |  |") in text
    assert "| IID_IWbemLocator | IID | scan | LIBID_Other |  |" in text
    assert "IID_12345678_9ABC_4DEF_8123_456789ABCDEF (unknown)" in text
    assert ("| [0x401000](binaryninja://?expr=0x401000) | main | CoCreateInstance | CLSID_WbemLocator | "
            "IID_IWbemLocator | pWbemLocator: IWbemLocator* (bundled vtable) |") in text
    assert "Unknown GUID-like" not in text and "## Notes" not in text and "Preview" not in text


def test_empty_report_and_candidates():
    text = results_markdown("t", candidates=[(0x5000, CLSID)])
    assert "No known GUIDs were found." in text and "No calls of the supported COM APIs were found." in text
    assert "## Unknown GUID-like values (1)" in text
    assert "| [0x5000](binaryninja://?expr=0x5000) | {4590F811-1D3A-11D0-891F-00AA004B2E24} | 1 |" in text
    assert "## Changes" not in text  # no counts given


def test_table_cells_are_escaped():
    calls = [AppliedCall(sample_call(function="operator|`x`\nnext"), note="a|b")]
    text = results_markdown("title | with pipe", calls=calls)
    assert "# title \\| with pipe" in text
    assert "operator\\|\\`x\\` next" in text and "IWbemLocator; a\\|b" in text


def test_result_text_variants():
    call = sample_call()
    for applied, expected in [
        (AppliedCall(call, "IUnknown", "fallback", "pUnknown"), "pUnknown: IUnknown* (IUnknown fallback)"),
        (AppliedCall(call, "IWbemLocator", "view", None), "IWbemLocator* (type from the view)"),
        (AppliedCall(call, None, "none", None, "user-defined variable kept"), "IWbemLocator; user-defined variable kept"),
    ]:
        assert expected in results_markdown("t", calls=[applied])


def test_rows_are_capped():
    many = annotations()[:1] * (MAX_REPORT_ROWS + 5)
    text = results_markdown("t", annotations=many)
    assert "5 more rows not shown." in text
    assert text.count("CLSID_WbemLocator") == MAX_REPORT_ROWS


def test_plaintext_report():
    calls = [AppliedCall(sample_call(), "IWbemLocator", "known", "pWbemLocator")]
    text = results_plaintext("Title", context=["ctx"], annotations=annotations(), calls=calls,
                             candidates=[(0x5000, CLSID)], counts={"errors": 0, "variables typed": 2})
    lines = text.splitlines()
    assert lines[:3] == ["Title", "=====", "ctx"]
    assert "variables typed: 2" in lines and "errors: 0" not in lines  # zero counts are left out
    assert "GUIDs (3):" in lines and "COM calls (1):" in lines
    assert any("CLSID_WbemLocator" in line and "0x10" in line for line in lines)
    assert "  0x5000  {4590F811-1D3A-11D0-891F-00AA004B2E24}  version 1" in lines


def test_search_and_database_reports():
    db = database()
    text = search_markdown("Locator", db.search("Locator"), db)
    assert "2 result(s) in 2 GUIDs (test \\| db)." in text  # LIBID_Other does not contain "Locator"
    assert "First" not in text and "In this view" not in text
    assert "| {DC12A687-737F-11CF-884D-00AA004B2E24} | IID_IWbemLocator | IID |" in text
    assert "0 result(s)" in search_markdown("zzz", [], db)
    summary = database_markdown(db, ["D:\\extra.json"], [("D:\\bad.json", "not valid JSON")], ["Interfaces: 9"])
    assert "- GUIDs: 2" in summary and "- Names: 3" in summary and "- Extra file: D:\\\\extra.json" in summary
    assert "- Extra file skipped: D:\\\\bad.json (not valid JSON)" in summary and "- Interfaces: 9" in summary
    assert "- Property keys: 0" in summary and "- ProgIDs: 0" in summary
    assert "| CLSID | 1 |" in summary and "| LIBID | 1 |" in summary
    assert "Source: none" in database_markdown(GUIDDatabase())


def test_plaintext_without_counts_or_context():
    text = results_plaintext("T")
    assert text.splitlines() == ["T", "=", "", "GUIDs (0):", "", "COM calls (0):"]


# --------------------------------------------------------------------------- outcomes, sections and search details


def test_annotation_outcomes_and_property_keys():
    key = GuidAnnotation(0x40, CLSID, "PKEY", "PKEY_Title", True, (GUIDInfo("WbemLocator", "CLSID"),), ("scan",),
                         (2, "PKEY_Title"))
    rows = [AnnotationResult(annotations()[0], "typed CLSID and named"), AnnotationResult(key, "skipped: inside f")]
    text = results_markdown("t", annotations=rows)
    assert "| scan, call |  | typed CLSID and named |" in text
    assert "| PKEY_Title | PKEY (pid 2) | scan | CLSID_WbemLocator | skipped: inside f |" in text
    plain = results_plaintext("t", annotations=rows)
    assert "0x40" in plain and "skipped: inside f" in plain


def test_changes_notes_preview_and_reasons():
    text = results_markdown("t", counts={"errors": 0}, notes=["var_18 receives A and B"],
                            no_calls_reason="CoCreateInstance (2) found, but no call site could be read.")
    assert "No changes were made." in text and "| errors |" not in text
    assert "## Notes\n\n- var_18 receives A and B" in text
    assert "CoCreateInstance (2) found, but no call site could be read." in text
    preview = results_markdown("t", counts={"variables typed": 3}, preview=True)
    assert "**Preview: nothing was changed.**" in preview and "## Changes" not in preview
    plain = results_plaintext("t", counts={}, notes=["n"], preview=True, no_calls_reason="nothing imported")
    lines = plain.splitlines()
    assert "Preview: nothing was changed." in lines and "  n" in lines and "  nothing imported" in lines
    assert "No changes were made." not in lines
    assert "No changes were made." in results_plaintext("t", counts={"errors": 0}).splitlines()


def test_strings_section():
    strings = [StringGuid(0x7000, CLSID, (GUIDInfo("WbemLocator", "CLSID"),), "new:{4590F811-...}", "commented"),
               StringGuid(0x7100, IID, (), "x" * 100, "not in the database")]
    text = results_markdown("t", strings=strings)
    assert "## GUIDs in strings (2)" in text
    assert ("| [0x7000](binaryninja://?expr=0x7000) | {4590F811-1D3A-11D0-891F-00AA004B2E24} | CLSID_WbemLocator | "
            "new:{4590F811-...} | commented |") in text
    assert "(unknown) | " + "x" * 77 + "... | not in the database |" in text
    plain = results_plaintext("t", strings=strings)
    assert "GUIDs in strings (2):" in plain and "0x7100" in plain


def test_result_text_for_several_outputs_and_extras():
    call = sample_call()
    outputs = (OutputResult(4, "IShellLinkW", "IUnknown", "fallback", "pShellLinkW", "", "ppv"),
               OutputResult(5, "IBindCtx", None, "none", None, "user-defined variable kept", "arg 5"))
    text = results_markdown("t", calls=[AppliedCall(call, outputs=outputs, note="extra")])
    assert ("ppv: pShellLinkW: IUnknown* (IUnknown fallback) for IShellLinkW; arg 5: IBindCtx; user-defined variable "
            "kept; extra") in text
    produced = GuidArg("CLSID", 1, None, CLSID, GUIDInfo("WbemLocator", "CLSID"))
    progid = GuidArg("CLSID", 1, None, None, None, None, "Some.ProgID")
    elements = (GuidArg("IID", 5, 0x20, IID, GUIDInfo("IWbemLocator", "IID"), element=0), GuidArg("IID", 5, element=1))
    extra = ComCall(call.site, ApiSpec("Wrapped", clsid=0, wraps="CoCreateInstance"), (progid,), multi_qi=elements,
                    produced=produced)
    row = results_markdown("t", calls=[AppliedCall(extra)])
    assert "| ProgID Some.ProgID |" in row
    assert "MULTI_QI: IID_IWbemLocator, IID ?; writes CLSID_WbemLocator; wrapper of CoCreateInstance" in row
    only_progid = ComCall(call.site, ApiSpec("CLSIDFromProgID"), (), produced=progid)
    assert "writes ProgID Some.ProgID" in results_markdown("t", calls=[AppliedCall(only_progid)])
    typed_note = AppliedCall(call, "IWbemLocator", "known", "p", "global kept")
    assert "p: IWbemLocator* (bundled vtable); global kept" in results_markdown("t", calls=[typed_note])


def test_search_details():
    db = database()
    first = search_markdown("Locator", db.search("Locator", limit=1), db, total=2)
    assert "First 1 of 2 results in 2 GUIDs; refine the query to see the rest" in first
    missing = search_markdown("{11112222-3333-4444-8555-666677778888}", [], db)
    assert "{11112222-3333-4444-8555-666677778888} is a valid GUID, but it is not in the database." in missing
    assert "No name contains this text." in search_markdown("zzz", [], db)
    unknown = GUID.from_string("{11112222-3333-4444-8555-666677778888}")
    found = search_markdown(str(unknown), [], db, occurrences={unknown: [0x2000, 0x2010]})
    assert ("In this view: [0x2000](binaryninja://?expr=0x2000), [0x2010](binaryninja://?expr=0x2010)."
            in found)
    absent = search_markdown(str(unknown), [], db, occurrences={unknown: []})
    assert "Its 16-byte form does not occur in this view." in absent
    assert "In this view" not in missing and "does not occur" not in missing  # no view, no claim
    null = GUID.from_string("{00000000-0000-0000-0000-000000000000}")
    assert "is not searched for in the view" in search_markdown(str(null), [], db, occurrences={})
    occurrences = {IID: [0x1000 + 0x10 * n for n in range(7)], CLSID: []}
    text = search_markdown("Locator", db.search("Locator"), db, occurrences=occurrences,
                           property_keys=[(CLSID, 2, "PKEY_Title")])
    assert "| GUID | Name | Kind | In this view |" in text
    assert "[0x1040](binaryninja://?expr=0x1040) and 2 more |" in text
    assert "| CLSID_WbemLocator | CLSID |  |" in text
    assert "## Property keys (1)" in text and "| {4590F811-1D3A-11D0-891F-00AA004B2E24} | 2 | PKEY_Title |" in text
    assert address_link(0x1A) == "[0x1a](binaryninja://?expr=0x1a)"


def test_text_from_the_binary_is_inert_markdown():
    """String contents and symbol names come from the binary: no live links, no inline HTML, no lost text."""
    planted = "[Update](https://x.example) <a href=x> & {4590F811-1D3A-11D0-891F-00AA004B2E24}"
    strings = [StringGuid(0x7000, CLSID, (GUIDInfo("WbemLocator", "CLSID"),), planted, "commented")]
    calls = [AppliedCall(sample_call(function="CComPtr<IUnknown>::CoCreateInstance"))]
    text = results_markdown("t", strings=strings, calls=calls, notes=["see [this](https://x.example)"])
    assert r"\[Update\]" in text and "&lt;a href=x&gt;" in text and "&amp; {4590F811" in text
    assert "CComPtr&lt;IUnknown&gt;::CoCreateInstance" in text and r"see \[this\]" in text
    assert "<a" not in text and "<IUnknown>" not in text
    assert re.search(r"(?<!\\)\]\(https://x", text) is None  # no live link: every "](" is escaped
    assert "[0x7000](binaryninja://?expr=0x7000)" in text  # the plugin's own links still work
    plain = results_plaintext("t", strings=strings, calls=calls)
    assert "CComPtr<IUnknown>::CoCreateInstance" in plain and "[Update](https://x.example)" in plain  # unchanged
    db = database()
    search = search_markdown("<b>[x](y)", [], db)
    assert r"# GUID database search: &lt;b&gt;\[x\](y)" in search and "<b>" not in search


def test_plaintext_report_says_how_many_rows_were_left_out():
    many = annotations()[:1] * (MAX_REPORT_ROWS + 5)
    calls = [AppliedCall(sample_call(), "IWbemLocator", "known", "pWbemLocator")] * (MAX_REPORT_ROWS + 3)
    strings = [StringGuid(0x4000, CLSID, (GUIDInfo("WbemLocator", "CLSID"),), "{%s}" % CLSID)] * (MAX_REPORT_ROWS + 2)
    candidates = [(0x5000, CLSID)] * (MAX_REPORT_ROWS + 1)
    text = results_plaintext("t", annotations=many, calls=calls, strings=strings, candidates=candidates)
    for left_out in (5, 3, 2, 1):
        assert f"  ... {left_out} more rows not shown (showing the first {MAX_REPORT_ROWS})" in text.splitlines()
    exact = results_plaintext("t", annotations=annotations()[:1] * MAX_REPORT_ROWS)
    assert "more rows not shown" not in exact  # nothing was left out, so nothing is said
