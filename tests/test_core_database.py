"""GUID database: model, queries, scanning, (de)serialisation and the bundled data."""

import gzip
import hashlib
import json
import random
import re
from pathlib import Path

import pytest

from com_guid.core.database import (BUNDLED_FILE, FORMAT_NAME, FORMAT_VERSION, KINDS, MAX_DOCUMENT_BYTES,
                                    MAX_NAME_LENGTH, SUPPLEMENT_FILE, GUIDDatabase, GUIDInfo, GuidMatch, bundled_path,
                                    is_valid_name, load_bundled, merged_database, read_bundled_file, split_symbol,
                                    supplement_path)
from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID, NULL_GUID

ROOT = Path(__file__).resolve().parent.parent
PROVENANCE = ROOT / "com_guid" / "data" / "PROVENANCE.md"

IUNKNOWN = GUID.from_string("{00000000-0000-0000-C000-000000000046}")
LOCATOR_CLSID = GUID.from_string("{4590F811-1D3A-11D0-891F-00AA004B2E24}")
LOCATOR_IID = GUID.from_string("{DC12A687-737F-11CF-884D-00AA004B2E24}")


@pytest.fixture(scope="module")
def bundled():
    return load_bundled()


def _shipped(name):
    """One shipped data file on its own (``guids.json.gz`` is the generated part, without the supplement)."""
    return GUIDDatabase.from_bytes(read_bundled_file(name, MAX_DOCUMENT_BYTES))


def small_db():
    db = GUIDDatabase(source="unit test")
    db.add(IUNKNOWN, GUIDInfo("IUnknown", "IID"))
    db.add(LOCATOR_CLSID, GUIDInfo("WbemLocator", "CLSID"))
    db.add(LOCATOR_IID, GUIDInfo("IWbemLocator", "IID"))
    db.add(LOCATOR_IID, GUIDInfo("LocatorLib", "LIBID"))
    return db


# --------------------------------------------------------------------------- names


def test_guid_info_symbol_and_validation():
    info = GUIDInfo("IWbemLocator", "IID")
    assert info.symbol == "IID_IWbemLocator" == str(info)
    for kind in KINDS:
        assert GUIDInfo("X", kind).kind == kind
    for bad_kind in ("iid", "guid", "PKEY", "", None, 1):
        with pytest.raises(ValueError):
            GUIDInfo("X", bad_kind)
    for bad_name in ("", "1abc", "a-b", "a b", "a" * (MAX_NAME_LENGTH + 1), None, 5, "café", "a\nb"):
        with pytest.raises(ValueError):
            GUIDInfo(bad_name, "IID")
    assert is_valid_name("a" * MAX_NAME_LENGTH) and is_valid_name("_x9")


@pytest.mark.parametrize("symbol, expected", [
    ("IID_IUnknown", GUIDInfo("IUnknown", "IID")),
    ("DIID_DWebBrowserEvents2", GUIDInfo("DWebBrowserEvents2", "IID")),
    ("CLSID_WbemLocator", GUIDInfo("WbemLocator", "CLSID")),
    ("LIBID_WUApiLib", GUIDInfo("WUApiLib", "LIBID")),
    ("IID_", None), ("GUID_NULL", None), ("IUnknown", None), ("IID_1x", None), (None, None), (7, None),
    ("CLSID_a-b", None),
])
def test_split_symbol(symbol, expected):
    assert split_symbol(symbol) == expected


# --------------------------------------------------------------------------- model and queries


def test_add_lookup_and_primary_names():
    db = small_db()
    assert len(db) == 3 and db.entry_count == 4 and bool(db)
    assert db.lookup(LOCATOR_IID) == GUIDInfo("IWbemLocator", "IID")
    assert db.lookup(str(LOCATOR_IID).lower()) == GUIDInfo("IWbemLocator", "IID")
    assert db.lookup_all(LOCATOR_IID) == (GUIDInfo("IWbemLocator", "IID"), GUIDInfo("LocatorLib", "LIBID"))
    assert db.lookup_kind(LOCATOR_IID, "LIBID") == GUIDInfo("LocatorLib", "LIBID")
    assert db.lookup_kind(LOCATOR_IID, "CLSID") is None
    assert db.lookup(NULL_GUID) is None and db.lookup_all(NULL_GUID) == ()
    assert db.lookup_bytes(LOCATOR_CLSID.to_bytes()) == GUIDInfo("WbemLocator", "CLSID")
    assert db.lookup_bytes(b"\x00" * 15) is None and db.lookup_bytes("x" * 16) is None
    assert db.kind_counts() == {"IID": 2, "CLSID": 1, "LIBID": 1, "GUID": 0}
    assert list(db) == sorted([IUNKNOWN, LOCATOR_CLSID, LOCATOR_IID])
    assert IUNKNOWN in db and str(IUNKNOWN) in db and "not a guid" not in db and 5 not in db


def test_add_is_idempotent_and_first_reorders():
    db = small_db()
    assert db.add(LOCATOR_IID, GUIDInfo("IWbemLocator", "IID")) is False
    assert db.add(LOCATOR_IID, GUIDInfo("LocatorLib", "LIBID"), first=True) is True
    assert db.lookup(LOCATOR_IID) == GUIDInfo("LocatorLib", "LIBID")
    assert db.lookup_bytes(LOCATOR_IID.to_bytes()) == GUIDInfo("LocatorLib", "LIBID")
    assert db.add(LOCATOR_IID, GUIDInfo("LocatorLib", "LIBID"), first=True) is False
    assert db.entry_count == 4
    with pytest.raises(TypeError):
        db.add(str(IUNKNOWN), GUIDInfo("IUnknown", "IID"))
    with pytest.raises(TypeError):
        db.add(IUNKNOWN, ("IUnknown", "IID"))


def test_lookup_type_errors():
    db = small_db()
    with pytest.raises(TypeError):
        db.lookup(1234)
    with pytest.raises(ParseError):
        db.lookup("{nope}")


def test_as_dict_is_the_spec_mapping():
    mapping = small_db().as_dict()
    assert list(mapping) == sorted(mapping)
    assert mapping["{DC12A687-737F-11CF-884D-00AA004B2E24}"] == GUIDInfo("IWbemLocator", "IID")
    assert all(isinstance(k, str) and isinstance(v, GUIDInfo) for k, v in mapping.items())


def test_find_name_and_search():
    db = small_db()
    assert db.find_name("IWbemLocator") == [(LOCATOR_IID, GUIDInfo("IWbemLocator", "IID"))]
    assert db.find_name("IID_IWbemLocator") == [(LOCATOR_IID, GUIDInfo("IWbemLocator", "IID"))]
    assert db.find_name("CLSID_IWbemLocator") == []
    assert db.find_name(None) == []
    hits = db.search("locator")  # shorter symbols first, then alphabetical
    assert [info.symbol for _g, info in hits] == ["IID_IWbemLocator", "LIBID_LocatorLib", "CLSID_WbemLocator"]
    assert db.search("{DC12A687-737F-11CF-884D-00AA004B2E24}") == [
        (LOCATOR_IID, GUIDInfo("IWbemLocator", "IID")), (LOCATOR_IID, GUIDInfo("LocatorLib", "LIBID"))]
    assert db.search("locator", limit=1) == hits[:1]
    assert db.search("   ") == [] and db.search(None) == []
    with pytest.raises(ValueError):
        db.search("x", limit=-1)


def test_merge_copy_and_merged_database():
    base = small_db()
    extra = GUIDDatabase([(LOCATOR_IID, GUIDInfo("MyLocator", "IID")), (NULL_GUID, GUIDInfo("Null", "IID"))])
    merged = merged_database(base, [extra])
    assert merged.lookup(LOCATOR_IID) == GUIDInfo("MyLocator", "IID")  # later databases win primary names
    assert base.lookup(LOCATOR_IID) == GUIDInfo("IWbemLocator", "IID")  # the inputs are not modified
    assert merged.lookup_bytes(bytes(16)) is None  # the null GUID is never indexed
    keep = small_db()
    assert keep.merge(extra, prefer_other=False) == 2
    assert keep.lookup(LOCATOR_IID) == GUIDInfo("IWbemLocator", "IID")
    assert keep.lookup_all(LOCATOR_IID)[-1] == GUIDInfo("MyLocator", "IID")
    clone = keep.copy()
    clone.add(IUNKNOWN, GUIDInfo("Other", "CLSID"))
    assert keep.lookup_all(IUNKNOWN) == (GUIDInfo("IUnknown", "IID"),)
    with pytest.raises(TypeError):
        keep.merge({"a": 1})


def test_merge_reorders_existing_names_to_the_front():
    db = small_db()
    other = GUIDDatabase([(LOCATOR_IID, GUIDInfo("LocatorLib", "LIBID")), (LOCATOR_IID, GUIDInfo("New", "CLSID"))])
    assert db.merge(other) == 1
    assert db.lookup_all(LOCATOR_IID) == (GUIDInfo("LocatorLib", "LIBID"), GUIDInfo("New", "CLSID"),
                                          GUIDInfo("IWbemLocator", "IID"))


# --------------------------------------------------------------------------- scanning


def test_find_known_reports_every_known_guid_in_address_order():
    db = small_db()
    blob = b"\xCC" * 4 + LOCATOR_IID.to_bytes() + b"\x00" * 12 + IUNKNOWN.to_bytes() + LOCATOR_CLSID.to_bytes()[:12]
    matches = db.find_known(blob, alignment=4, base=0x4000)
    assert [(m.address, m.info.symbol) for m in matches] == [(0x4004, "IID_IWbemLocator"), (0x4020, "IID_IUnknown")]
    assert matches[0].names == (GUIDInfo("IWbemLocator", "IID"), GUIDInfo("LocatorLib", "LIBID"))
    assert matches[0].guid == LOCATOR_IID
    assert db.find_known(blob, alignment=8, base=0x4000)[0].address == 0x4020
    assert db.find_known(blob, alignment=1, base=0x4000, max_results=1)[0].address == 0x4004
    assert db.find_known(blob, max_results=0) == []


def test_find_known_never_matches_the_null_guid():
    db = GUIDDatabase([(NULL_GUID, GUIDInfo("Nothing", "CLSID"))])
    assert db.find_known(bytes(4096), alignment=1) == []
    assert db.lookup(NULL_GUID) == GUIDInfo("Nothing", "CLSID")


def test_find_known_matches_do_not_overlap():
    db = GUIDDatabase([(IUNKNOWN, GUIDInfo("IUnknown", "IID"))])
    blob = IUNKNOWN.to_bytes() + IUNKNOWN.to_bytes()
    assert [m.address for m in db.find_known(blob, alignment=1)] == [0, 16]


def test_find_known_argument_checks():
    db = small_db()
    with pytest.raises(ParseError):
        db.find_known("text")
    for kwargs in ({"alignment": 0}, {"base": -1}, {"max_results": -1}, {"base": True}):
        with pytest.raises(ValueError):
            db.find_known(b"", **kwargs)
    assert GUIDDatabase().find_known(IUNKNOWN.to_bytes()) == []


def test_find_known_matches_brute_force():
    db = small_db()
    rng = random.Random(42)
    guids = [IUNKNOWN, LOCATOR_CLSID, LOCATOR_IID]
    for _ in range(300):
        blob = bytearray(rng.randbytes(rng.randrange(0, 300)))
        for _ in range(rng.randrange(0, 4)):
            if len(blob) >= 16:
                position = rng.randrange(0, len(blob) - 15)
                blob[position:position + 16] = rng.choice(guids).to_bytes()
        alignment = rng.choice([1, 2, 4, 8, 16])
        base = rng.randrange(0, 64)
        expected, next_free = [], 0
        for offset in range(len(blob) - 15):
            if (base + offset) % alignment or offset < next_free:
                continue
            if db.lookup_bytes(bytes(blob[offset:offset + 16])) is not None:
                expected.append(base + offset)
                next_free = offset + 16
        assert [m.address for m in db.find_known(bytes(blob), alignment=alignment, base=base)] == expected


def test_guid_match_names_default():
    match = GuidMatch(0, IUNKNOWN, GUIDInfo("IUnknown", "IID"))
    assert match.names == (GUIDInfo("IUnknown", "IID"),)


# --------------------------------------------------------------------------- serialisation


def test_document_round_trip_preserves_name_order():
    db = small_db()
    document = db.to_document()
    assert document["format"] == FORMAT_NAME and document["version"] == FORMAT_VERSION
    assert document["entries"][-2:] == [["DC12A687-737F-11CF-884D-00AA004B2E24", "IID", "IWbemLocator"],
                                        ["DC12A687-737F-11CF-884D-00AA004B2E24", "LIBID", "LocatorLib"]]
    again = GUIDDatabase.from_document(json.loads(json.dumps(document)))
    assert list(again.items()) == list(db.items()) and again.source == "unit test"
    for compress in (True, False):
        blob = db.to_bytes(compress=compress)
        assert (blob[:2] == b"\x1f\x8b") is compress
        assert list(GUIDDatabase.from_bytes(blob).items()) == list(db.items())
    assert not hasattr(db, "save")  # the core does no file writes (see tests/test_storage.py)


def test_serialisation_is_deterministic():
    db = small_db()
    assert db.to_bytes(compress=False) == small_db().to_bytes(compress=False)
    reordered = GUIDDatabase(source="unit test")
    for guid, infos in reversed(list(db.items())):
        for info in infos:
            reordered.add(guid, info)
    assert reordered.to_bytes(compress=False) == db.to_bytes(compress=False)


def valid_document():
    return {"format": FORMAT_NAME, "version": 1, "source": "s",
            "entries": [["00000000-0000-0000-C000-000000000046", "IID", "IUnknown"]]}


@pytest.mark.parametrize("mutate, message", [
    (lambda d: [], "JSON object"),
    (lambda d: {**d, "extra": 1}, "unknown keys"),
    (lambda d: {**d, "format": "other"}, "not a GUID database"),
    (lambda d: {k: v for k, v in d.items() if k != "format"}, "not a GUID database"),
    (lambda d: {**d, "version": 2}, "version"),
    (lambda d: {**d, "version": True}, "version"),
    (lambda d: {**d, "version": "1"}, "version"),
    (lambda d: {**d, "source": 5}, "source"),
    (lambda d: {**d, "source": "x" * 513}, "source"),
    (lambda d: {**d, "entries": {}}, "entries must be a list"),
    (lambda d: {k: v for k, v in d.items() if k != "entries"}, "entries must be a list"),
    (lambda d: {**d, "entries": [["a", "b"]]}, "entry 0"),
    (lambda d: {**d, "entries": [["a", "b", "c", "d"]]}, "entry 0"),
    (lambda d: {**d, "entries": ["x"]}, "entry 0"),
    (lambda d: {**d, "entries": [[1, "IID", "X"]]}, "entry 0"),
    (lambda d: {**d, "entries": d["entries"] + [["zz", "IID", "X"]]}, "entry 1"),
    (lambda d: {**d, "entries": [["00000000-0000-0000-C000-000000000046", "PKEY", "X"]]}, "kind"),
    (lambda d: {**d, "entries": [["00000000-0000-0000-C000-000000000046", "IID", "bad name"]]}, "name"),
])
def test_invalid_documents(mutate, message):
    with pytest.raises(ParseError, match=message):
        GUIDDatabase.from_document(mutate(valid_document()))


def test_entry_limit():
    document = valid_document()
    document["entries"] = document["entries"] * 3
    assert len(GUIDDatabase.from_document(document, max_entries=3)) == 1
    with pytest.raises(ParseError, match="exceed"):
        GUIDDatabase.from_document(document, max_entries=2)
    with pytest.raises(ValueError):
        GUIDDatabase.from_document(document, max_entries=-1)


def test_byte_and_file_level_errors():
    with pytest.raises(ParseError):
        GUIDDatabase.from_bytes(b"\x1f\x8b garbage")
    with pytest.raises(ParseError):
        GUIDDatabase.from_bytes(json.dumps(valid_document()).encode(), max_bytes=10)
    assert not hasattr(GUIDDatabase, "load")  # user files are read by the plugin's storage module


def test_the_core_reads_only_its_own_data_files():
    assert read_bundled_file(SUPPLEMENT_FILE, MAX_DOCUMENT_BYTES)[:1] == b"{"
    with pytest.raises(ParseError, match="larger than 10 bytes"):
        read_bundled_file(SUPPLEMENT_FILE, 10)
    with pytest.raises(OSError):
        read_bundled_file("missing.json", 100)
    for name in ("", ".", "..", "../LICENSE", "data/guids.json.gz", "..\\LICENSE",str(Path(bundled_path())), None):
        with pytest.raises(ValueError):
            read_bundled_file(name, 100)


def test_value_cap_admits_every_valid_document_and_stops_bombs():
    limit = 300
    db = GUIDDatabase(source="," * 512)  # a source text full of commas counts too
    for number in range(limit):
        guid = GUID.from_bytes(number.to_bytes(4, "little") + bytes(range(1, 13)))
        db.add(guid, GUIDInfo(f"Name{number}", "IID"))
        db.add_property_key(guid, number, f"PKEY_P{number}")
        db.add_progid(f"Prog.Id{number}", guid)
    document = db.to_document()
    assert (len(document["entries"]), len(document["propertykeys"]), len(document["progids"])) == (limit,) * 3
    for text in (json.dumps(document), json.dumps(document, indent=2)):  # compact and pretty-printed
        for blob in (text.encode(), gzip.compress(text.encode(), mtime=0)):
            loaded = GUIDDatabase.from_bytes(blob, max_entries=limit)
            assert loaded.to_document() == document
    bomb = gzip.compress(b"[" + b"{}," * (12 * limit) + b"{}]", mtime=0)
    with pytest.raises(ParseError, match="more JSON values"):
        GUIDDatabase.from_bytes(bomb, max_entries=limit)
    with pytest.raises(ValueError):
        GUIDDatabase.from_bytes(text.encode(), max_entries=-1)


def test_bundled_and_supplement_files_load_under_the_value_cap():
    assert len(_shipped(BUNDLED_FILE)) > 15_000
    assert _shipped(SUPPLEMENT_FILE).progid_count == 50


def test_source_is_optional():
    document = valid_document()
    del document["source"]
    assert GUIDDatabase.from_document(document).source == ""


# --------------------------------------------------------------------------- bundled database


def test_bundled_file_exists_and_is_small():
    path = Path(bundled_path())
    assert path.name == "guids.json.gz" and path.is_file()
    assert path.stat().st_size < 1024 * 1024
    supplement = Path(supplement_path())
    assert supplement.name == SUPPLEMENT_FILE and supplement.is_file() and supplement.parent == path.parent


def test_bundled_known_answers_from_the_windows_sdk(bundled):
    # Values as published in the Windows SDK headers (unknwn.h, oaidl.h, wbemcli.h, taskschd.h, bits.h,
    # shobjidl_core.h, exdisp.h, objidl.h).
    expected = {
        "{00000000-0000-0000-C000-000000000046}": "IID_IUnknown",
        "{00000001-0000-0000-C000-000000000046}": "IID_IClassFactory",
        "{00020400-0000-0000-C000-000000000046}": "IID_IDispatch",
        "{0000010B-0000-0000-C000-000000000046}": "IID_IPersistFile",
        "{4590F811-1D3A-11D0-891F-00AA004B2E24}": "CLSID_WbemLocator",
        "{DC12A687-737F-11CF-884D-00AA004B2E24}": "IID_IWbemLocator",
        "{9556DC99-828C-11CF-A37E-00AA003240C7}": "IID_IWbemServices",
        "{DC12A681-737F-11CF-884D-00AA004B2E24}": "IID_IWbemClassObject",
        "{027947E1-D731-11CE-A357-000000000001}": "IID_IEnumWbemClassObject",
        "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}": "CLSID_TaskScheduler",
        "{2FABA4C7-4DA9-4013-9697-20CC3FD40F85}": "IID_ITaskService",
        "{8CFAC062-A080-4C15-9A88-AA7C2AF80DFC}": "IID_ITaskFolder",
        "{4991D34B-80A1-4291-83B6-3328366B9097}": "CLSID_BackgroundCopyManager",
        "{5CE34C0D-0DC9-4C1F-897C-DAA1B78CEE7C}": "IID_IBackgroundCopyManager",
        "{37668D37-507E-4160-9316-26306D150B12}": "IID_IBackgroundCopyJob",
        "{00021401-0000-0000-C000-000000000046}": "CLSID_ShellLink",
        "{000214F9-0000-0000-C000-000000000046}": "IID_IShellLinkW",
        "{0002DF01-0000-0000-C000-000000000046}": "CLSID_InternetExplorer",
        "{D30C1661-CDAF-11D0-8A3E-00C04FC9E26E}": "IID_IWebBrowser2",
        "{3AD05575-8857-4850-9277-11B85BDB8E09}": "CLSID_FileOperation",
        "{947AAB5F-0A5C-4C13-B4D6-4BF7836FC9F8}": "IID_IFileOperation",
    }
    for text, symbol in expected.items():
        names = [info.symbol for info in bundled.lookup_all(text)]
        assert symbol in names, (text, names)


def test_bundled_names_of_one_guid_follow_the_documented_order(bundled):
    names = [info.symbol for info in bundled.lookup_all("{56A868B1-0AD4-11CE-B03A-0020AF0BA770}")]
    assert names == ["IID_IMediaControl", "LIBID_QuartzNetTypeLib"]
    rank = {"IID": 0, "CLSID": 1, "LIBID": 2, "GUID": 3}
    for _guid, infos in _shipped(BUNDLED_FILE).items():  # the generated part, without the supplement
        kinds = [rank[i.kind] for i in infos]
        assert kinds == sorted(kinds)


def test_bundled_has_no_null_guid_and_only_valid_names(bundled):
    assert NULL_GUID not in bundled
    assert all(is_valid_name(i.name) and i.kind in KINDS for _g, infos in bundled.items() for i in infos)


def _provenance_number(pattern):
    match = re.search(pattern, PROVENANCE.read_text(encoding="utf-8"))
    assert match, pattern
    return match.group(1)


def test_bundled_counts_match_provenance(bundled):
    generated = _shipped(BUNDLED_FILE)
    assert len(generated) == int(_provenance_number(r"Result: (\d+) distinct GUIDs"))
    assert generated.entry_count == int(_provenance_number(r"distinct GUIDs with (\d+) names"))
    counts = generated.kind_counts()
    assert counts["IID"] == int(_provenance_number(r"\((\d+) `IID`"))
    assert counts["CLSID"] == int(_provenance_number(r"(\d+) `CLSID`,"))
    assert counts["LIBID"] == int(_provenance_number(r"\n?(\d+) `LIBID`,"))
    assert counts["GUID"] == int(_provenance_number(r"(\d+) `GUID`\)"))
    assert generated.property_key_count == int(_provenance_number(r"give (\d+) distinct \(format ID"))
    assert len({fmtid for fmtid, _pid, _name in generated.property_keys()}) == int(
        _provenance_number(r"pairs over (\d+)\s+format IDs"))
    assert sum(len(infos) > 1 for _g, infos in generated.items()) == int(
        _provenance_number(r"(\d+) GUIDs have more than one name"))
    assert "win32metadata 63.0.31" in bundled.source and "curated supplement" in bundled.source
    supplement = _shipped(SUPPLEMENT_FILE)
    assert supplement.entry_count == int(_provenance_number(r"(\d+) names for \d+ GUIDs"))
    assert supplement.progid_count == int(_provenance_number(r"and\s+(\d+) ProgIDs"))
    assert sum(guid not in generated for guid in supplement) == int(_provenance_number(r"\((\d+) of them not in"))
    assert len(bundled) == len(generated) + sum(guid not in generated for guid in supplement)


def test_bundled_document_checksum_matches_provenance():
    document = gzip.decompress(Path(bundled_path()).read_bytes())
    assert len(document) == int(_provenance_number(r"decompressed JSON document: (\d+) bytes"))
    assert hashlib.sha256(document).hexdigest() == _provenance_number(r"decompressed JSON document: \d+ bytes, "
                                                                      r"SHA-256\s+`([0-9a-f]{64})`")
    # The shipped file re-encodes to exactly the same JSON document.
    assert _shipped(BUNDLED_FILE).to_bytes(compress=False) == document


@pytest.mark.parametrize("name", ["interfaces.json.gz", "apis.json.gz"])
def test_generated_data_checksums_match_provenance(name):
    document = gzip.decompress((ROOT / "com_guid" / "data" / name).read_bytes())
    pattern = rf"`{re.escape(name)}`: \d+ bytes; decompressed JSON document: (\d+) bytes, SHA-256\s+`([0-9a-f]{{64}})`"
    match = re.search(pattern, PROVENANCE.read_text(encoding="utf-8"))
    assert match and int(match.group(1)) == len(document) and match.group(2) == hashlib.sha256(document).hexdigest()


def test_supplement_entries_are_the_documented_ones(bundled):
    expected = {
        "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}": "CLSID_CMSTPLUA",
        "{6EDD6D74-C007-4E75-B76A-E5740995E24C}": "IID_ICMLuaUtil",
        "{0D43FE01-F093-11CF-8940-00A0C9054228}": "CLSID_FileSystemObject",
        "{72C24DD5-D70A-438B-8A42-98424B88AFB8}": "CLSID_WshShell",
        "{00024500-0000-0000-C000-000000000046}": "CLSID_ExcelApplication",
        "{49B2791A-B1AE-4C90-9B8E-E860BA07F889}": "CLSID_MMC20Application",
    }
    for text, symbol in expected.items():
        assert bundled.lookup(text).symbol == symbol, text
    assert [i.symbol for i in bundled.lookup_all("{49B2791A-B1AE-4C90-9B8E-E860BA07F889}")] == [
        "CLSID_MMC20Application", "CLSID_Application"]  # the supplement's name wins
    assert bundled.clsid_for_progid("wscript.shell") == GUID.from_string("{72C24DD5-D70A-438B-8A42-98424B88AFB8}")
    assert bundled.clsid_for_progid("Schedule.Service") == GUID.from_string("{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}")
    for progid, clsid in _shipped(SUPPLEMENT_FILE).progids():
        assert bundled.lookup_kind(clsid, "CLSID") is not None, progid  # every ProgID leads to a named class


def test_bundled_other_guids_and_property_keys(bundled):
    assert bundled.lookup("{4C96BE40-915C-11CF-99D3-00AA004AE837}").symbol == "SID_STopLevelBrowser"
    assert bundled.lookup("{B97D20BB-F46A-4C97-BA10-5E3608430854}").symbol == "FOLDERID_Startup"
    assert bundled.property_key("{F29F85E0-4FF9-1068-AB91-08002B27B3D9}", 2) == "PKEY_Title"
    assert bundled.find_name("FOLDERID_Startup") == [(GUID.from_string("{B97D20BB-F46A-4C97-BA10-5E3608430854}"),
                                                      GUIDInfo("FOLDERID_Startup", "GUID"))]


def test_bundled_copies_are_independent(bundled):
    first, second = load_bundled(), load_bundled()
    first.add(IUNKNOWN, GUIDInfo("Changed", "CLSID"), first=True)
    assert second.lookup(IUNKNOWN) == GUIDInfo("IUnknown", "IID")
    assert load_bundled().lookup(IUNKNOWN) == GUIDInfo("IUnknown", "IID")


def test_third_party_notice_is_shipped():
    notice = (ROOT / "com_guid" / "data" / "LICENSE-win32metadata.txt").read_text(encoding="utf-8")
    assert "Copyright (c) Microsoft Corporation." in notice and "MIT License" in notice


def test_conflicting_duplicate_property_keys_and_progids_are_refused():
    fmtid = "F29F85E0-4FF9-1068-AB91-08002B27B3D9"
    base = {"format": FORMAT_NAME, "version": FORMAT_VERSION, "entries": []}
    same = GUIDDatabase.from_document(dict(base, propertykeys=[[fmtid, 2, "PKEY_Title"], [fmtid, 2, "PKEY_Title"]],
                                           progids=[["My.App", str(LOCATOR_CLSID)], ["my.app", str(LOCATOR_CLSID)]]))
    assert same.property_key_count == 1 and same.progid_count == 1  # exact duplicates are harmless
    with pytest.raises(ParseError, match=r"property key 1: .* is already named 'PKEY_Title'"):
        GUIDDatabase.from_document(dict(base, propertykeys=[[fmtid, 2, "PKEY_Title"], [fmtid, 2, "PKEY_Other"]]))
    with pytest.raises(ParseError, match=r"ProgID 1: 'MY.APP' is already mapped to"):
        GUIDDatabase.from_document(dict(base, progids=[["My.App", str(LOCATOR_CLSID)], ["MY.APP", str(IUNKNOWN)]]))
