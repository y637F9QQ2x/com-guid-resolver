"""GUID database: the GUID kind, property keys, ProgIDs, subsets and search totals."""

import json

import pytest

from com_guid.core.database import (KIND_GUID, MAX_PROGID_LENGTH, PROPERTY_KEY_SIZE, GUIDDatabase, GUIDInfo,
                                    GuidMatch, is_valid_progid, merged_database, parse_symbol)
from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID, NULL_GUID

FMTID = GUID.from_string("{F29F85E0-4FF9-1068-AB91-08002B27B3D9}")
OTHER_FMTID = GUID.from_string("{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}")
FOLDER = GUID.from_string("{B97D20BB-F46A-4C97-BA10-5E3608430854}")
IUNKNOWN = GUID.from_string("{00000000-0000-0000-C000-000000000046}")
SHELL = GUID.from_string("{72C24DD5-D70A-438B-8A42-98424B88AFB8}")


def keyed():
    db = GUIDDatabase(source="t")
    db.add(FMTID, GUIDInfo("FMTID_SummaryInformation", KIND_GUID))
    db.add_property_key(FMTID, 2, "PKEY_Title")
    db.add_property_key(FMTID, 4, "PKEY_Author")
    db.add_property_key(OTHER_FMTID, 5, "PKEY_AppUserModel_ID")  # format ID without a name of its own
    return db


def test_guid_kind_symbols_and_parse_symbol():
    info = GUIDInfo("FOLDERID_Startup", KIND_GUID)
    assert info.symbol == "FOLDERID_Startup" == str(info)
    assert parse_symbol("SID_STopLevelBrowser") == GUIDInfo("SID_STopLevelBrowser", KIND_GUID)
    assert parse_symbol("IID_IUnknown") == GUIDInfo("IUnknown", "IID")
    for bad in ("IID_", "CLSID_1x", "a-b", "", None, 5):
        assert parse_symbol(bad) is None
    db = GUIDDatabase([(FOLDER, info)])
    assert db.find_name("FOLDERID_Startup") == [(FOLDER, info)]
    assert db.kind_counts()["GUID"] == 1


def test_property_keys_model():
    db = keyed()
    assert db.property_key(FMTID, 2) == "PKEY_Title" and db.property_key(str(FMTID), 3) is None
    assert db.property_key(IUNKNOWN, 2) is None and db.property_key_count == 3
    assert list(db.property_keys()) == [(OTHER_FMTID, 5, "PKEY_AppUserModel_ID"), (FMTID, 2, "PKEY_Title"),
                                        (FMTID, 4, "PKEY_Author")]  # format ID order, then property ID
    assert db.add_property_key(FMTID, 2, "PKEY_Other") is False  # an existing name is kept
    assert db.add_property_key(FMTID, 2, "PKEY_Title") is False
    assert db.add_property_key(FMTID, 2, "PKEY_Other", replace=True) is True and db.property_key(FMTID, 2) == "PKEY_Other"
    for args in ((FMTID, -1, "X"), (FMTID, 1 << 32, "X"), (FMTID, True, "X"), (FMTID, 1, "bad name"),
                 (NULL_GUID, 1, "X")):
        with pytest.raises(ValueError):
            db.add_property_key(*args)
    with pytest.raises(TypeError):
        db.add_property_key(str(FMTID), 1, "X")


def test_find_known_reports_property_keys():
    db = keyed()
    pid = (2).to_bytes(4, "little")
    blob = FMTID.to_bytes() + pid + OTHER_FMTID.to_bytes() + (5).to_bytes(4, "little") + \
        OTHER_FMTID.to_bytes() + (6).to_bytes(4, "little") + FMTID.to_bytes()[:16]
    matches = db.find_known(blob, alignment=4, base=0x100)
    assert [(m.address, m.info.symbol, m.property_key) for m in matches] == [
        (0x100, "FMTID_SummaryInformation", (2, "PKEY_Title")),
        (0x114, "PKEY_AppUserModel_ID", (5, "PKEY_AppUserModel_ID")),  # known only through the key
        (0x13C, "FMTID_SummaryInformation", None),  # no property ID after it: the plain GUID
    ]
    assert matches[0].size == PROPERTY_KEY_SIZE and matches[2].size == 16
    assert GuidMatch(0, FMTID, GUIDInfo("X", "GUID")).size == 16
    only_keys = GUIDDatabase()
    only_keys.add_property_key(OTHER_FMTID, 5, "PKEY_AppUserModel_ID")
    assert len(only_keys.find_known(OTHER_FMTID.to_bytes() + (5).to_bytes(4, "little"))) == 1
    assert only_keys.find_known(OTHER_FMTID.to_bytes() + (9).to_bytes(4, "little")) == []


def test_progids():
    db = GUIDDatabase()
    assert db.add_progid("WScript.Shell", SHELL) is True and db.add_progid("WScript.Shell", SHELL) is False
    assert db.clsid_for_progid(" wscript.SHELL ") == SHELL and db.clsid_for_progid("Other") is None
    assert db.clsid_for_progid(5) is None and db.progid_count == 1
    assert db.add_progid("wscript.shell", IUNKNOWN) is False and db.clsid_for_progid("WScript.Shell") == SHELL
    assert db.add_progid("wscript.shell", IUNKNOWN, replace=True) and db.clsid_for_progid("WScript.Shell") == IUNKNOWN
    assert list(db.progids()) == [("wscript.shell", IUNKNOWN)]
    for bad in ("", "1abc", "has space", "x" * (MAX_PROGID_LENGTH + 1), None, "a!b"):
        assert not is_valid_progid(bad)
        with pytest.raises(ValueError):
            db.add_progid(bad, SHELL)
    assert is_valid_progid("Excel.Application.16") and is_valid_progid("My-Tool.Class_1")
    with pytest.raises(TypeError):
        db.add_progid("X.Y", str(SHELL))


def test_serialisation_of_keys_and_progids():
    db = keyed()
    db.add_progid("WScript.Shell", SHELL)
    document = db.to_document()
    assert document["propertykeys"][0] == ["9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3", 5, "PKEY_AppUserModel_ID"]
    assert document["progids"] == [["WScript.Shell", "72C24DD5-D70A-438B-8A42-98424B88AFB8"]]
    again = GUIDDatabase.from_document(json.loads(json.dumps(document)))
    assert list(again.property_keys()) == list(db.property_keys()) and list(again.progids()) == list(db.progids())
    plain = GUIDDatabase([(IUNKNOWN, GUIDInfo("IUnknown", "IID"))]).to_document()
    assert "propertykeys" not in plain and "progids" not in plain  # documents without them stay as before


@pytest.mark.parametrize("key, value, message", [
    ("propertykeys", {}, "propertykeys must be a list"),
    ("propertykeys", [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", "2", "PKEY_Title"]], "property key 0"),
    ("propertykeys", [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", True, "PKEY_Title"]], "property key 0"),
    ("propertykeys", [["bad", 2, "PKEY_Title"]], "property key 0"),
    ("propertykeys", [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", -2, "PKEY_Title"]], "property key 0"),
    ("propertykeys", [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", 2]], "property key 0"),
    ("progids", "x", "progids must be a list"),
    ("progids", [["WScript.Shell"]], "ProgID 0"),
    ("progids", [["bad progid", "72C24DD5-D70A-438B-8A42-98424B88AFB8"]], "ProgID 0"),
    ("progids", [["WScript.Shell", "nope"]], "ProgID 0"),
])
def test_invalid_keys_and_progids(key, value, message):
    document = {"format": "com-guid-database", "version": 1, "entries": [], key: value}
    with pytest.raises(ParseError, match=message):
        GUIDDatabase.from_document(document)


def test_limits_for_keys_and_progids():
    document = {"format": "com-guid-database", "version": 1, "entries": [],
                "propertykeys": [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", n, f"PKEY_{n}"] for n in range(3)],
                "progids": [[f"A.B{n}", "72C24DD5-D70A-438B-8A42-98424B88AFB8"] for n in range(3)]}
    assert GUIDDatabase.from_document(document, max_entries=3).property_key_count == 3
    with pytest.raises(ParseError, match="property keys exceed"):
        GUIDDatabase.from_document(document, max_entries=2)
    document["propertykeys"] = []
    with pytest.raises(ParseError, match="ProgIDs exceed"):
        GUIDDatabase.from_document(document, max_entries=2)


def test_merge_and_copy_carry_keys_and_progids():
    base = keyed()
    base.add_progid("WScript.Shell", SHELL)
    extra = GUIDDatabase()
    extra.add_property_key(FMTID, 2, "PKEY_Renamed")
    extra.add_progid("WScript.Shell", IUNKNOWN)
    merged = merged_database(base, [extra])
    assert merged.property_key(FMTID, 2) == "PKEY_Renamed" and merged.clsid_for_progid("WScript.Shell") == IUNKNOWN
    assert base.property_key(FMTID, 2) == "PKEY_Title"
    kept = base.copy()
    kept.merge(extra, prefer_other=False)
    assert kept.property_key(FMTID, 2) == "PKEY_Title" and kept.clsid_for_progid("WScript.Shell") == SHELL
    clone = base.copy()
    clone.add_property_key(FMTID, 9, "PKEY_New")
    assert base.property_key(FMTID, 9) is None


def test_subset_and_search_totals():
    db = GUIDDatabase([(IUNKNOWN, GUIDInfo("IUnknown", "IID")), (FOLDER, GUIDInfo("FOLDERID_Startup", KIND_GUID)),
                       (SHELL, GUIDInfo("WshShell", "CLSID")), (SHELL, GUIDInfo("ShellAlias", "CLSID"))])
    part = db.subset([SHELL, NULL_GUID])
    assert list(part.items()) == [(SHELL, (GUIDInfo("WshShell", "CLSID"), GUIDInfo("ShellAlias", "CLSID")))]
    assert db.search_count("shell") == 2 and len(db.search("shell", limit=1)) == 1
    assert db.search_count(str(SHELL)) == 2 and db.search_count("") == 0
    keys = keyed()
    assert [k[2] for k in keys.search_property_keys("pkey_")] == ["PKEY_Title", "PKEY_Author",
                                                                   "PKEY_AppUserModel_ID"]
    assert [k[2] for k in keys.search_property_keys(str(FMTID))] == ["PKEY_Title", "PKEY_Author"]
    assert keys.search_property_keys("  ") == [] and keys.search_property_keys(None) == []
    assert len(keys.search_property_keys("PKEY", limit=1)) == 1
    with pytest.raises(ValueError):
        keys.search_property_keys("x", limit=-1)
