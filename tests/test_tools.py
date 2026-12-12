"""tools/gen_guid_db.py: ECMA-335 primitives, extraction from a synthetic .winmd, robustness.

A tiny but complete metadata file (PE container, CLI header, #~/#Strings/#Blob/#GUID streams and nine
tables) is assembled here, so the extractor is tested end to end without the 24 MB Windows.Win32.winmd.
With ``COM_GUID_WINMD`` pointing to that file, the bundled database is also regenerated and compared.
"""

import gzip
import hashlib
import importlib.util
import json
import os
import random
import re
import struct
import sys
from pathlib import Path

import pytest

from com_guid import storage
from com_guid.core.database import GUIDDatabase
from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("com_guid_tools_gen_guid_db", ROOT / "tools" / "gen_guid_db.py")
tool = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = tool  # dataclasses resolve annotations through sys.modules
_spec.loader.exec_module(tool)

IFOO = GUID.from_string("{11111111-2222-4333-8444-555555555555}")
FOO = GUID.from_string("{22222222-3333-4444-8555-666666666666}")
BAR = GUID.from_string("{33333333-4444-4555-8666-777777777777}")
IBAZ = GUID.from_string("{44444444-5555-4666-8777-888888888888}")
BAZLIB = GUID.from_string("{55555555-6666-4777-8888-999999999999}")
DEVENTS = GUID.from_string("{66666666-7777-4888-8999-AAAAAAAAAAAA}")
OTHER = GUID.from_string("{77777777-8888-4999-8AAA-BBBBBBBBBBBB}")
SHARED = IBAZ  # also used by a coclass, to test the name order of one GUID


# --------------------------------------------------------------------------- ECMA-335 primitives


@pytest.mark.parametrize("encoded, value", [  # ECMA-335 II.23.2 examples
    (b"\x03", 0x03), (b"\x7f", 0x7F), (b"\x80\x80", 0x80), (b"\xae\x57", 0x2E57), (b"\xbf\xff", 0x3FFF),
    (b"\xc0\x00\x40\x00", 0x4000), (b"\xdf\xff\xff\xff", 0x1FFFFFFF),
])
def test_compressed_integers(encoded, value):
    assert tool.decode_compressed(tool.ByteReader(encoded + b"\x00"), 0) == (value, len(encoded))


@pytest.mark.parametrize("encoded", [b"\xe0\x00\x00\x00", b"\xff", b"\x80", b"\xc0\x00", b""])
def test_bad_compressed_integers(encoded):
    with pytest.raises(ParseError):
        tool.decode_compressed(tool.ByteReader(encoded), 0)


def test_coded_indexes():
    assert tool.decode_coded((5 << 2) | 1, tool.TYPE_DEF_OR_REF) == (0x01, 5)
    assert tool.decode_coded((7 << 5) | 3, tool.HAS_CUSTOM_ATTRIBUTE) == (0x02, 7)
    assert tool.decode_coded((2 << 3) | 3, tool.CUSTOM_ATTRIBUTE_TYPE) == (0x0A, 2)
    for unused in (0, 1, 4, 5, 7):
        with pytest.raises(ParseError):
            tool.decode_coded(unused, tool.CUSTOM_ATTRIBUTE_TYPE)


def test_guid_attribute_blob():
    blob = b"\x01\x00" + IFOO.to_bytes() + b"\x00\x00"
    assert tool.parse_guid_attribute(blob) == IFOO
    for bad in (blob[:-1], b"\x02\x00" + blob[2:], blob[:-2] + b"\x01\x00", b""):
        with pytest.raises(ParseError):
            tool.parse_guid_attribute(bad)


# --------------------------------------------------------------------------- a synthetic winmd


class Heaps:
    def __init__(self):
        self.strings = bytearray(b"\x00")
        self.string_index = {"": 0}
        self.blob = bytearray(b"\x00")

    def s(self, text):
        if text not in self.string_index:
            self.string_index[text] = len(self.strings)
            self.strings += text.encode() + b"\x00"
        return self.string_index[text]

    def b(self, data):
        assert len(data) < 0x80
        index = len(self.blob)
        self.blob += bytes([len(data)]) + data
        return index


def _pad4(data):
    return bytes(data) + b"\x00" * (-len(data) % 4)


def build_winmd():
    """Interfaces, a coclass, a struct with a GUID, GUID constants and two methods with parameters."""
    h = Heaps()
    u16 = struct.Struct("<H").pack
    u32 = struct.Struct("<I").pack

    def guid_value(guid):
        return h.b(b"\x01\x00" + guid.to_bytes() + b"\x00\x00")

    typerefs = [  # (scope, name, namespace); 1-based rows
        ("GuidAttribute", "Windows.Win32.Foundation.Metadata"), ("Guid", "System"), ("ValueType", "System"),
        ("Object", "System"), ("IUnknown", "Windows.Win32.System.Com"), ("Enum", "System"),
    ]
    guid_typeref = 2
    guid_field_sig = h.b(bytes([0x06, 0x11, (guid_typeref << 2) | 1]))
    int_field_sig = h.b(bytes([0x06, 0x08]))
    enum_value_sig = h.b(bytes([0x06, 0x07]))   # uint16 value__
    enum_ref = (7 << 2) | 0                    # TypeDef row 7 (the enum), TypeDefOrRef tag 0
    typedefs = [  # (flags, name, namespace, extends coded, field list, method list)
        (0x0, "<Module>", "", 0, 1, 1),
        (0xA1, "IFoo", "Test", 0, 1, 1),
        (0x101, "Foo", "Test", (3 << 2) | 1, 1, 2),
        (0x101, "Shared", "Test", (3 << 2) | 1, 1, 2),
        (0x181, "Apis", "Test", (4 << 2) | 1, 1, 2),
        (0x108, "SOME_STRUCT", "Test", (3 << 2) | 1, 8, 3),
        (0x101, "FLAGS", "Test", (6 << 2) | 1, 9, 3),
    ]
    fields = [  # (flags, name, signature)
        (0x16, "CLSID_Bar", guid_field_sig), (0x16, "IID_IBaz", guid_field_sig),
        (0x16, "LIBID_BazLib", guid_field_sig), (0x16, "DIID_DEvents", guid_field_sig),
        (0x16, "GUID_SOMETHING", guid_field_sig), (0x16, "CLSID_NotGuid", int_field_sig),
        (0x16, "CLSID_GUID_NULL", guid_field_sig), (0x06, "Value", int_field_sig), (0x06, "value__", enum_value_sig),
    ]
    method_sigs = [  # DoIt(int32 a, FLAGS f, void* b) -> int32 ; CoCreateThing(Guid* rclsid, void** ppv) -> int32
        bytes([0x20, 0x03, 0x08, 0x08, 0x11, enum_ref, 0x0F, 0x01]),
        bytes([0x00, 0x02, 0x08, 0x0F, 0x11, (guid_typeref << 2) | 1, 0x0F, 0x0F, 0x01]),
    ]
    methods = [(0, 0, 0x5C6, "DoIt", h.b(method_sigs[0]), 1), (0, 0x80, 0x96, "CoCreateThing", h.b(method_sigs[1]), 4)]
    params = [(0, 1, "a"), (0, 2, "f"), (0, 3, "b"), (0, 1, "rclsid"), (0, 2, "ppv")]
    interface_impls = [(2, (5 << 2) | 1)]  # IFoo : IUnknown
    memberrefs = [((1 << 3) | 1, ".ctor", h.b(b"\x20\x0b\x01")),   # GuidAttribute::.ctor
                  ((4 << 3) | 1, ".ctor", h.b(b"\x20\x00\x01"))]   # System.Object::.ctor (another attribute)
    ctor = (1 << 3) | 3
    attributes = [  # (parent HasCustomAttribute coded, type, value)
        ((2 << 5) | 3, ctor, guid_value(IFOO)), ((3 << 5) | 3, ctor, guid_value(FOO)),
        ((4 << 5) | 3, ctor, guid_value(SHARED)), ((6 << 5) | 3, ctor, guid_value(OTHER)),
        ((1 << 5) | 1, ctor, guid_value(BAR)), ((2 << 5) | 1, ctor, guid_value(IBAZ)),
        ((3 << 5) | 1, ctor, guid_value(BAZLIB)), ((4 << 5) | 1, ctor, guid_value(DEVENTS)),
        ((5 << 5) | 1, ctor, guid_value(OTHER)), ((6 << 5) | 1, ctor, guid_value(OTHER)),
        ((7 << 5) | 1, ctor, guid_value(GUID(0, 0, 0, bytes(8)))),
        ((2 << 5) | 3, (2 << 3) | 3, h.b(b"\x01\x00\x00\x00")),  # an attribute that is not a GuidAttribute
    ]
    tables = {
        0x00: [u16(0) + u16(h.s("test.winmd")) + u16(1) + u16(0) + u16(0)],
        0x01: [u16(0) + u16(h.s(n)) + u16(h.s(ns)) for n, ns in typerefs],
        0x02: [u32(f) + u16(h.s(n)) + u16(h.s(ns)) + u16(e) + u16(fl) + u16(ml) for f, n, ns, e, fl, ml in typedefs],
        0x04: [u16(f) + u16(h.s(n)) + u16(s) for f, n, s in fields],
        0x06: [u32(r) + u16(i) + u16(f) + u16(h.s(n)) + u16(s) + u16(p) for r, i, f, n, s, p in methods],
        0x08: [u16(f) + u16(q) + u16(h.s(n)) for f, q, n in params],
        0x09: [u16(c) + u16(i) for c, i in interface_impls],
        0x0A: [u16(c) + u16(h.s(n)) + u16(s) for c, n, s in memberrefs],
        0x0C: [u16(p) + u16(t) + u16(v) for p, t, v in attributes],
    }
    valid = sum(1 << t for t in tables)
    stream = u32(0) + bytes([2, 0, 0, 1]) + struct.pack("<QQ", valid, 0)
    stream += b"".join(u32(len(tables[t])) for t in sorted(tables))
    stream += b"".join(b"".join(tables[t]) for t in sorted(tables))
    streams = [("#~", _pad4(stream)), ("#Strings", _pad4(h.strings)), ("#Blob", _pad4(h.blob)),
               ("#GUID", bytes(16))]
    version = _pad4(b"v4.0.30319\x00")
    header_size = 16 + len(version) + 4 + sum(8 + len(_pad4(name.encode() + b"\x00")) for name, _d in streams)
    root = u32(0x424A5342) + u16(1) + u16(1) + u32(0) + u32(len(version)) + version + u16(0) + u16(len(streams))
    offset = header_size
    for name, data in streams:
        root += u32(offset) + u32(len(data)) + _pad4(name.encode() + b"\x00")
        offset += len(data)
    metadata = root + b"".join(data for _n, data in streams)
    section_rva, section_file = 0x2000, 0x200
    cli = u32(72) + u16(2) + u16(5) + u32(section_rva + 72) + u32(len(metadata)) + bytes(56)
    section = cli + metadata
    pe = bytearray(section_file)
    pe[0:2] = b"MZ"
    pe[0x3C:0x40] = u32(0x40)
    pe[0x40:0x44] = b"PE\x00\x00"
    coff = 0x44
    pe[coff:coff + 20] = u16(0x14C) + u16(1) + bytes(12) + u16(224) + u16(0x2102)
    optional = coff + 20
    pe[optional:optional + 2] = u16(0x10B)
    pe[optional + 92:optional + 96] = u32(16)
    pe[optional + 96 + 14 * 8:optional + 96 + 15 * 8] = u32(section_rva) + u32(72)
    table = optional + 224
    pe[table:table + 40] = (b".text\x00\x00\x00" + u32(len(section)) + u32(section_rva) + u32(len(section))
                            + u32(section_file) + bytes(16))
    return bytes(pe) + section


WINMD = build_winmd()


def test_metadata_layout_of_the_synthetic_file():
    md = tool.Winmd(WINMD)
    assert md.version == "v4.0.30319"
    assert [md.rows[t] for t in (0x01, 0x02, 0x04, 0x06, 0x08, 0x0C)] == [6, 7, 9, 2, 5, 12]
    assert md.string(md.row(0x02, 2)[1]) == "IFoo"
    with pytest.raises(ParseError):
        md.row(0x02, 8)
    with pytest.raises(ParseError):
        md.row(0x02, 0)
    with pytest.raises(ParseError):
        md.string(10 ** 6)
    with pytest.raises(ParseError):
        md.blob(10 ** 6)


def test_extraction_records_and_statistics():
    extractor = tool.Extractor(tool.Winmd(WINMD))
    records = extractor.records()
    found = sorted((str(r.guid), r.kind, r.name, r.origin) for r in records)
    assert found == sorted([
        (str(IFOO), "IID", "IFoo", "typedef"), (str(FOO), "CLSID", "Foo", "typedef"),
        (str(SHARED), "CLSID", "Shared", "typedef"), (str(BAR), "CLSID", "Bar", "constant"),
        (str(IBAZ), "IID", "IBaz", "constant"), (str(BAZLIB), "LIBID", "BazLib", "constant"),
        (str(DEVENTS), "IID", "DEvents", "constant"), (str(OTHER), "GUID", "GUID_SOMETHING", "constant"),
    ])
    stats = extractor.stats
    assert stats["interfaces"] == 1 and stats["coclasses"] == 2
    assert stats["skipped: struct with a GUID"] == 1
    assert stats["constants other"] == 1  # GUID_SOMETHING: kind GUID with its full name
    assert stats["skipped: not a System.Guid field"] == 1
    assert stats["skipped: null GUID (CLSID_GUID_NULL)"] == 1


def test_built_database_orders_names_per_guid():
    db = tool.build_database(tool.Extractor(tool.Winmd(WINMD)).records(), "synthetic")
    assert [i.symbol for i in db.lookup_all(SHARED)] == ["IID_IBaz", "CLSID_Shared"]  # IID first
    assert db.lookup(IFOO).symbol == "IID_IFoo" and db.lookup(DEVENTS).symbol == "IID_DEvents"
    assert db.lookup(OTHER).symbol == "GUID_SOMETHING"
    assert len(db) == 7 and db.entry_count == 8 and db.source == "synthetic"
    stats = tool.database_stats(db)
    assert stats["guids"] == 7 and stats["names"] == 8 and stats["null guid present"] is False
    assert stats["rfc4122 versions"] == {4: 7} and stats["guids with several names"] == 1


def test_vtable_and_function_snapshots():
    reader = tool.VtableReader(tool.Extractor(tool.Winmd(WINMD)))
    interface = reader.interface("IFoo")
    assert interface == {"namespace": "Test", "base": "IUnknown", "methods": [
        {"name": "DoIt", "return": "4", "params": [["a", "4"], ["f", "2"], ["b", "ptr"]]}]}
    assert reader.interface("Missing") is None
    assert reader.functions(["CoCreateThing", "Nope"]) == {
        "CoCreateThing": {"namespace": "Test", "params": [["rclsid", "ptr"], ["ppv", "ptr"]], "ret": "4"}}


def test_command_line_end_to_end(tmp_path, capsys):
    winmd = tmp_path / "test.winmd"
    winmd.write_bytes(WINMD)
    output = tmp_path / "out.json.gz"
    assert tool.main([str(winmd), str(output), "--source", "synthetic test"]) == 0
    db = storage.load_database(output)
    assert len(db) == 7 and db.source == "synthetic test"
    printed = capsys.readouterr().out
    assert "interfaces: 1" in printed and "coclasses: 2" in printed
    digest = re.search(r"JSON document \d+ bytes, sha256 ([0-9a-f]{64})", printed).group(1)
    assert digest == hashlib.sha256(gzip.decompress(output.read_bytes())).hexdigest()
    apis = tmp_path / "apis.json"
    interfaces = tmp_path / "interfaces.json.gz"
    roles = tmp_path / "roles.json"
    assert tool.main([str(winmd), str(tmp_path / "again.json"), "--apis", str(apis), "--interfaces",
                      str(interfaces), "--apis-db", str(roles)]) == 0
    snapshot = json.loads(apis.read_text(encoding="utf-8"))
    assert "CoCreateInstance" in snapshot["missing"] and snapshot["functions"] == {}
    packed = tmp_path / "apis.json.gz"  # a .gz snapshot: the same JSON bytes, gzip with mtime 0
    assert tool.main([str(winmd), str(tmp_path / "third.json"), "--apis", str(packed)]) == 0
    assert gzip.decompress(packed.read_bytes()) == apis.read_bytes() and packed.read_bytes()[4:8] == bytes(4)
    assert b"\r" not in apis.read_bytes()
    document = json.loads(gzip.decompress(interfaces.read_bytes()))
    assert document["format"] == "com-guid-interfaces" and [e[0] for e in document["interfaces"]] == ["IFoo"]
    assert json.loads(roles.read_text(encoding="utf-8"))["apis"] == [
        ["CoCreateThing", "", {"guids": [["CLSID", 0]]}]]
    with pytest.raises(SystemExit):  # KNOWN_VTABLES interfaces are not in the synthetic file
        tool.main([str(winmd), str(tmp_path / "x.json"), "--vtables", str(tmp_path / "vt.json")])


# --------------------------------------------------------------------------- robustness


@pytest.mark.parametrize("data", [b"", b"MZ", b"not a pe file at all", WINMD[:0x100], WINMD[:0x230]])
def test_malformed_files_raise_parse_error(data):
    with pytest.raises(ParseError):
        tool.Winmd(data)


def test_fuzz_winmd_parser():
    """Mutated metadata files either parse or raise ParseError, nothing else."""
    rng = random.Random(42)
    parsed = 0
    for _ in range(2000):
        data = bytearray(WINMD)
        for _ in range(rng.randrange(1, 4)):
            position = rng.randrange(len(data))
            data[position] = rng.randrange(256)
        if rng.random() < 0.1:
            del data[rng.randrange(len(data)):]
        try:
            extractor = tool.Extractor(tool.Winmd(bytes(data)))
            extractor.records()
            reader = tool.VtableReader(extractor)
            reader.interface("IFoo")
            reader.functions(["CoCreateThing"])
            tool.property_keys(extractor, tool.Attributes(extractor))
            tool.interface_database(extractor, None, "fuzz")
            tool.api_database(extractor, "fuzz")
            parsed += 1
        except ParseError:
            pass
    assert parsed > 0


def test_fuzz_compressed_integers():
    rng = random.Random(42)
    for _ in range(2000):
        data = rng.randbytes(rng.randrange(0, 5))
        try:
            value, end = tool.decode_compressed(tool.ByteReader(data), 0)
        except ParseError:
            continue
        assert 0 <= value <= 0x1FFFFFFF and end <= len(data)


@pytest.mark.skipif(not os.environ.get("COM_GUID_WINMD"), reason="set COM_GUID_WINMD to Windows.Win32.winmd")
def test_regenerating_the_bundled_database_is_reproducible(tmp_path):
    """All three generated files, and both snapshots, equal what Windows.Win32.winmd gives today."""
    data = ROOT / "com_guid" / "data"
    source = storage.load_database(data / "guids.json.gz").source
    out = {name: tmp_path / name for name in ("guids.json.gz", "interfaces.json.gz", "apis.json.gz",
                                              "vtables.json", "snapshot-apis.json.gz")}
    assert tool.main([os.environ["COM_GUID_WINMD"], str(out["guids.json.gz"]), "--source", source,
                      "--interfaces", str(out["interfaces.json.gz"]), "--apis-db", str(out["apis.json.gz"]),
                      "--vtables", str(out["vtables.json"]), "--apis", str(out["snapshot-apis.json.gz"])]) == 0
    for name in ("guids.json.gz", "interfaces.json.gz", "apis.json.gz"):
        assert gzip.decompress(out[name].read_bytes()) == gzip.decompress((data / name).read_bytes()), name
    assert out["vtables.json"].read_text(encoding="utf-8") == (ROOT / "tests" / "data" /
                                                               "win32metadata_vtables.json").read_text(encoding="utf-8")
    assert gzip.decompress(out["snapshot-apis.json.gz"].read_bytes()) == gzip.decompress(
        (ROOT / "tests" / "data" / "win32metadata_apis.json.gz").read_bytes())


# --------------------------------------------------------------------------- interface, API and property-key helpers


def test_parse_property_key_and_string_attributes():
    fmtid, pid = tool.parse_property_key("{497408003, 54418, 20189, 140, 35, 224, 192, 255, 238, 127, 14}, 5")
    assert fmtid == GUID.from_string("{1DA5D803-D492-4EDD-8C23-E0C0FFEE7F0E}") and pid == 5
    for bad in ("{1, 2}, 3", "{4294967296, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 1",
                "{1, 70000, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 1", "{1, 0, 0, 999, 0, 0, 0, 0, 0, 0, 0}, 1",
                "{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 4294967296"):
        with pytest.raises(ParseError):
            tool.parse_property_key(bad)
    text = "{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, 0"
    assert tool.parse_string_attribute(b"\x01\x00" + bytes([len(text)]) + text.encode() + b"\x00\x00") == text
    for bad in (b"", b"\x02\x00\x01a", b"\x01\x00\x05ab", b"\x01\x00\x02\xff\xfe\x00\x00"):
        with pytest.raises(ParseError):
            tool.parse_string_attribute(bad)


def test_safe_identifier():
    taken = set()
    assert [tool.safe_identifier(name, taken) for name in ("this", "a", "a", "1x", "This", "", "b-c", "class")] == [
        "this_", "a", "a2", "_1x", "This_", "p", "b_c", "class_"]


def test_api_spec_derivation():
    interfaces = {"IFoo", "IBar"}

    def spec(params, name="Fn"):
        return tool._api_spec(name, params, interfaces)

    assert spec([["REFCLSID", "rclsid", "k"], ["IUnknown*", "outer", ""], ["uint32_t", "ctx", ""],
                 ["REFIID", "riid", "k"], ["void**", "ppv", "oc"]]) == {
        "guids": [["CLSID", 0], ["IID", 3]], "out": 4, "iid": 3}
    assert spec([["REFIID", "riid", "k"], ["void**", "ppv", "o"]]) == {"guids": [["IID", 0]], "out": 1, "iid": 0}
    assert spec([["IFoo**", "ppFoo", "o"], ["IBar**", "ppBar", "o"]]) == {
        "guids": [], "out": 0, "out_interface": "IFoo", "extra_outs": [[1, "IBar"]]}
    assert spec([["REFGUID", "guidService", "k"], ["REFIID", "riid", "k"], ["void**", "ppv", "oc"]])["guids"] == [
        ["SID", 0], ["IID", 1]]
    assert spec([["GUID*", "rguid", ""], ["IFoo**", "pp", "o"]], "LoadMyTypeLib")["guids"] == [["LIBID", 0]]
    assert spec([["REFCLSID", "c", "k"], ["uint32_t", "n", ""], ["MULTI_QI*", "res", ""]])["multi_qi"] == [1, 2]
    # A plain GUID argument (SHGetKnownFolderPath's FOLDERID) is recorded although it has no COM role.
    assert spec([["REFGUID", "rfid", "k"], ["int32_t", "x", ""]]) == {"guids": [["GUID", 0]]}
    assert spec([["GUID*", "pguid", ""]], "SetThing") == {"guids": [["GUID", 0]]}  # non-const input too
    assert spec([["IFoo**", "pp", ""]]) is None  # not an out-parameter
    assert spec([["GUID*", "pclsid", "o"]]) is None  # an out GUID is no argument role
    assert spec([["int32_t", "x", ""]]) is None  # nothing COM about it
    # An interface pointer returned as the value (SHCreateMemStream returns IStream*).
    assert tool._api_spec("Make", [["uint8_t*", "p", ""]], interfaces, "IFoo*") == {"guids": [], "returns": "IFoo"}
    assert tool._api_spec("Make", [], interfaces, "IFoo**") is None  # not an interface pointer
    assert tool._api_spec("Make", [], interfaces, "INotOne*") is None  # not an interface
    assert tool._api_spec("Make", [], interfaces, "HRESULT") is None
    assert tool._api_spec("Make", [["REFIID", "riid", "k"]], interfaces, "IBar*") == {
        "guids": [["IID", 0]], "returns": "IBar"}
