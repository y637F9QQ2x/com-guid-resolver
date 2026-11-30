"""A re-run on an unchanged view writes nothing and reports no changes; only real writes are counted."""

import binaryninja as bn
import pytest

import comsample as cs
from com_guid import bn_adapter as adapter
from com_guid.core.database import load_bundled
from com_guid.core.naming import COMMENT_PREFIX

WRITES = ("symbol", "data_var", "comment", "function_comment", "user_var", "tag", "function_type")
MONIKER = "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"


@pytest.fixture(scope="module")
def database():
    return load_bundled()


def run(bv, database, **options):
    return adapter.run(bv, database, adapter.RunOptions(**options))


def changes(summary):
    """The counts that stand for writes (everything but kept / skipped / unchanged / errors)."""
    counts = summary.as_counts()
    for key in ("existing GUID names kept", "GUIDs inside functions skipped", "user variables kept",
                "annotations already in place", "errors"):
        counts.pop(key)
    return {key: value for key, value in counts.items() if value}


def writes_since(bv, mark):
    return [m for m in bv.mutations[mark:] if m[0] in WRITES]


def test_rerun_of_an_unchanged_view_counts_nothing_as_changed(database):
    bv = cs.build_view()
    first = run(bv, database, comment_guids=True)
    assert first.summary.guids_named == 9 and first.summary.calls_commented == 6 and first.summary.calls_tagged == 6
    assert first.summary.variables_typed == 4 and first.summary.guid_comments == 9
    assert first.summary.unchanged == 0
    mark = len(bv.mutations)
    second = run(bv, database, comment_guids=True)
    assert changes(second.summary) == {}
    # every annotation of the first run is confirmed: 9 types + 9 names + 9 comments, 6 call comments, 6 tags,
    # 4 variables, 1 global
    assert second.summary.unchanged == 44 and second.summary.errors == 0
    assert writes_since(bv, mark) == []  # and nothing was written again (no undo entries without a change)
    outcomes = {a.annotation.address: a.outcome for a in second.annotations}
    assert outcomes[cs.guid_address(cs.CLSID_WBEMLOCATOR)] == "typed CLSID and named; commented (already in place)"
    main = bv.get_function_at(cs.TEXT)
    assert main.comments[cs.TEXT + 0x10].startswith(f"{COMMENT_PREFIX} CoCreateInstance(CLSID_WbemLocator")
    assert [t for t in main.tags if t[0] == cs.TEXT + 0x10] == [(cs.TEXT + 0x10, adapter.TAG_TYPE,
                                                                 main.comments[cs.TEXT + 0x10][len(COMMENT_PREFIX):]
                                                                 .strip())]


def test_rerun_report_lists_no_changes(database):
    from com_guid.core.report import results_plaintext
    bv = cs.build_view()
    run(bv, database)
    second = run(bv, database)
    text = results_plaintext("t", counts=second.summary.as_counts())
    assert "GUID symbols written" not in text and "call comments" not in text and "variables typed" not in text
    assert "annotations already in place: 35" in text


def test_only_what_the_user_changed_is_written_again(database):
    bv = cs.build_view()
    run(bv, database)
    main = bv.get_function_at(cs.TEXT)
    main.comments[cs.TEXT + 0x10] = "my note"  # the user replaced the plugin's comment line
    main.tags = [t for t in main.tags if t[0] != cs.TEXT + 0x20]  # and removed one tag
    locator = cs.guid_address(cs.CLSID_WBEMLOCATOR)
    bv.data_vars[locator] = bn.DataVariable(bv, locator, bn.Type("named", "char[16]"), True)  # analysis redid it
    var = next(v for v in main.vars if v.name == "pWbemLocator")
    main.user_vars[var.identifier] = (bn.Type("pointer", "void*"), "pWbemLocator")  # type lost, name ours
    mark = len(bv.mutations)
    second = run(bv, database)
    assert changes(second.summary) == {"GUID data variables typed": 1, "call comments": 1, "calls tagged": 1,
                                       "variables typed": 1}
    assert second.summary.variables_renamed == 0  # the name was already ours
    assert sorted(m[0] for m in writes_since(bv, mark)) == ["data_var", "function_comment", "tag", "user_var"]
    assert main.comments[cs.TEXT + 0x10].startswith("my note\n" + COMMENT_PREFIX)
    assert bv.data_vars[locator].type.text == "CLSID"
    assert main.user_vars[var.identifier][0].text == "IWbemLocator*"


def test_a_duplicated_tag_is_rewritten(database):
    bv = cs.build_view()
    run(bv, database)
    main = bv.get_function_at(cs.TEXT)
    tag = next(t for t in main.tags if t[0] == cs.TEXT + 0x10)
    main.tags.append(tag)
    second = run(bv, database)
    assert second.summary.calls_tagged == 1
    assert [t for t in main.tags if t[0] == cs.TEXT + 0x10] == [tag]


def test_tag_in_place_needs_the_reader_and_tolerates_failures():
    class NoReader:
        def add_tag(self, *args):
            raise AssertionError("not reached")

    assert adapter._tag_in_place(NoReader(), 0x10, "x") is False

    class Broken:
        def get_tags_at(self, addr, arch=None, auto=None):
            raise RuntimeError("no arch")

    assert adapter._tag_in_place(Broken(), 0x10, "x") is False
    assert adapter._tag_call(object(), 0x10, "x") is None  # no add_tag at all


def test_same_type_compares_equal_objects_and_text():
    class Weird:
        def __eq__(self, other):
            raise RuntimeError("no comparison")

        def __str__(self):
            raise RuntimeError("no text")

    a, b = bn.Type("named", "IID"), bn.Type("named", "IID")
    assert adapter._same_type(a, a) and adapter._same_type(a, b)
    assert not adapter._same_type(a, bn.Type("named", "CLSID"))
    assert not adapter._same_type(None, a) and not adapter._same_type(a, None)
    assert not adapter._same_type(Weird(), a)


def test_string_comment_rerun_is_not_counted(database):
    bv = bn.BinaryView(bytes(0x200), start=0x3000)
    bv.add_string(0x3000, MONIKER, wide=True)
    first = run(bv, database, resolve_calls=False)
    assert first.summary.string_comments == 1
    assert bv.comments[0x3000] == f"{COMMENT_PREFIX} CLSID_CMSTPLUA in string"
    second = run(bv, database, resolve_calls=False)
    assert second.summary.string_comments == 0 and second.summary.unchanged == 1
    assert [s.outcome for s in second.strings] == ["commented (already in place)"]
