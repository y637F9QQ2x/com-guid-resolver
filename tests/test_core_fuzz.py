"""Seeded fuzzing of every parser and scanner: only ParseError may escape, results stay consistent.

Every test runs at least 2000 iterations with ``random.Random(42)`` so failures are reproducible.
"""

import copy
import gzip
import json
import random
import string

import pytest

from com_guid.core.comcalls import (API_SPECS, HANDWRITTEN_SPECS, QUERY_INTERFACE, ApiCatalog, Arg, CallSite,
                                    _parse_apis, normalize_api_name, resolve_call)
from com_guid.core.database import GUIDDatabase, GUIDInfo, split_symbol
from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID, MIN_DISTINCT_BYTES, OLE_DATA4, RFC_VERSIONS, plausible_guid_bytes, scan_guids
from com_guid.core.jsonio import decode_json, decompress_capped
from com_guid.core.naming import plan_guid_annotations
from com_guid.core.reader import ByteReader
from com_guid.core.vtable import HANDWRITTEN_VTABLES, InterfaceCatalog, _parse_interfaces

ITERATIONS = 2000
SEED = 42

KNOWN = [GUID.from_string(text) for text in (
    "{00000000-0000-0000-C000-000000000046}", "{4590F811-1D3A-11D0-891F-00AA004B2E24}",
    "{DC12A687-737F-11CF-884D-00AA004B2E24}", "{9556DC99-828C-11CF-A37E-00AA003240C7}",
    "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}", "{2FABA4C7-4DA9-4013-9697-20CC3FD40F85}",
)]


def small_database():
    db = GUIDDatabase()
    names = ["IUnknown", "WbemLocator", "IWbemLocator", "IWbemServices", "TaskScheduler", "ITaskService"]
    kinds = ["IID", "CLSID", "IID", "IID", "CLSID", "IID"]
    for guid, name, kind in zip(KNOWN, names, kinds):
        db.add(guid, GUIDInfo(name, kind))
    return db


def random_buffer(rng, max_length=512):
    """Random bytes with planted GUIDs, zero runs and GUID-like fragments."""
    blob = bytearray(rng.randbytes(rng.randrange(0, max_length)))
    for _ in range(rng.randrange(0, 4)):
        if len(blob) < 16:
            break
        position = rng.randrange(0, len(blob) - 15)
        choice = rng.random()
        if choice < 0.4:
            blob[position:position + 16] = rng.choice(KNOWN).to_bytes()
        elif choice < 0.6:
            blob[position:position + 16] = bytes(16)
        elif choice < 0.8:
            blob[position + 8:position + 16] = OLE_DATA4
        else:
            blob[position + 7] = 0x40 | (blob[position + 7] & 0x0F)
            blob[position + 8] = 0x80 | (blob[position + 8] & 0x3F)
    return bytes(blob)


def mutate(rng, data: bytes) -> bytes:
    data = bytearray(data)
    for _ in range(rng.randrange(1, 6)):
        operation = rng.randrange(5)
        if operation == 0 and data:
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif operation == 1 and data:
            del data[rng.randrange(len(data)):]
        elif operation == 2:
            position = rng.randrange(len(data) + 1)
            data[position:position] = rng.randbytes(rng.randrange(1, 9))
        elif operation == 3 and data:
            position = rng.randrange(len(data))
            data[position] = rng.randrange(256)
        elif data:
            start = rng.randrange(len(data))
            del data[start:start + rng.randrange(1, 9)]
    return bytes(data)


# --------------------------------------------------------------------------- GUID parsing


def test_fuzz_from_bytes():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        data = rng.randbytes(rng.randrange(0, 40))
        offset = rng.randrange(-4, 44)
        try:
            guid = GUID.from_bytes(data, offset)
        except ParseError:
            assert offset < 0 or offset + 16 > len(data)
            continue
        assert guid.to_bytes() == data[offset:offset + 16]


def _text_variants(rng):
    guid = GUID.from_bytes(rng.randbytes(16))
    text = guid.to_string(braces=rng.random() < 0.5, uppercase=rng.random() < 0.5)
    if rng.random() < 0.8:
        chars = list(text)
        for _ in range(rng.randrange(1, 4)):
            choice = rng.randrange(4)
            position = rng.randrange(len(chars) + 1)
            alphabet = string.hexdigits + "{}-_ \t\n\x00g٤é"
            if choice == 0 and chars:
                del chars[min(position, len(chars) - 1)]
            elif choice == 1:
                chars.insert(position, rng.choice(alphabet))
            elif chars:
                chars[min(position, len(chars) - 1)] = rng.choice(alphabet)
        text = "".join(chars)
    return guid, text


def test_fuzz_from_string():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        original, text = _text_variants(rng)
        try:
            parsed = GUID.from_string(text)
        except ParseError:
            continue
        canonical = parsed.to_string()
        assert GUID.from_string(canonical) == parsed
        compact = "".join(c for c in text if c in string.hexdigits)
        assert compact.upper() == canonical.strip("{}").replace("-", "")


def test_fuzz_random_strings_never_crash():
    rng = random.Random(SEED)
    alphabet = string.printable + "٤é\U0001F600"
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 60)))
        try:
            GUID.from_string(text)
        except ParseError:
            pass


# --------------------------------------------------------------------------- scanners


def _reference_scan(blob, alignment, base, versions, include_ole, overlapping=False):
    """Straightforward re-implementation of the documented heuristic."""
    found, next_free = [], 0
    for offset in range(len(blob) - 15):
        if (base + offset) % alignment or offset < next_free:
            continue
        raw = blob[offset:offset + 16]
        rfc = (raw[8] & 0xC0) == 0x80 and (raw[7] >> 4) in versions and len(set(raw)) >= MIN_DISTINCT_BYTES
        ole = include_ole and raw[8:] == OLE_DATA4
        if rfc or ole:
            found.append((base + offset, GUID.from_bytes(raw)))
            if not overlapping:
                next_free = offset + 16
    return found


def test_fuzz_scan_guids_matches_reference():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        blob = random_buffer(rng)
        alignment = rng.choice([1, 2, 4, 8, 16, 3, 32])
        base = rng.randrange(0, 1 << rng.choice([8, 32, 63]))
        versions = RFC_VERSIONS if rng.random() < 0.7 else frozenset(rng.sample(range(16), rng.randrange(0, 16)))
        include_ole = rng.random() < 0.8
        overlapping = rng.random() < 0.3
        hits = scan_guids(blob, alignment=alignment, base=base, versions=versions, include_ole=include_ole,
                          overlapping=overlapping)
        assert hits == _reference_scan(blob, alignment, base, versions, include_ole, overlapping)
        for address, guid in hits:
            assert address % alignment == 0
            assert plausible_guid_bytes(guid.to_bytes(), versions, include_ole)


def test_fuzz_find_known_matches_reference():
    rng = random.Random(SEED)
    db = small_database()
    known = {g.to_bytes() for g in KNOWN}
    for _ in range(ITERATIONS):
        blob = random_buffer(rng)
        alignment = rng.choice([1, 2, 4, 8, 16])
        base = rng.randrange(0, 1 << 40)
        expected, next_free = [], 0
        for offset in range(len(blob) - 15):
            if (base + offset) % alignment or offset < next_free:
                continue
            if blob[offset:offset + 16] in known:
                expected.append(base + offset)
                next_free = offset + 16
        matches = db.find_known(blob, alignment=alignment, base=base)
        assert [m.address for m in matches] == expected
        assert all(m.info == db.lookup(m.guid) for m in matches)


def test_fuzz_byte_reader():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        reader = ByteReader(rng.randbytes(rng.randrange(0, 20)))
        offset, size = rng.randrange(-3, 24), rng.randrange(-2, 10)
        method = rng.choice(["u8", "u16", "u32", "u64", "bytes"])
        try:
            if method == "bytes":
                value = reader.bytes_at(offset, size)
                assert len(value) == size
            else:
                getattr(reader, method)(offset, big_endian=rng.random() < 0.5) if method != "u8" else reader.u8(offset)
        except ParseError:
            width = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "bytes": size}[method]
            assert offset < 0 or width < 0 or offset + width > len(reader)


# --------------------------------------------------------------------------- database documents


def _valid_blob(rng):
    db = small_database()
    return db.to_bytes(compress=rng.random() < 0.5)


def test_fuzz_database_bytes():
    rng = random.Random(SEED)
    accepted = 0
    for _ in range(ITERATIONS):
        blob = mutate(rng, _valid_blob(rng))
        try:
            db = GUIDDatabase.from_bytes(blob)
        except ParseError:
            continue
        accepted += 1
        assert GUIDDatabase.from_bytes(db.to_bytes()).to_document() == db.to_document()
    assert accepted > 0


def _mutate_document(rng, document):
    choice = rng.randrange(10)
    entries = document["entries"]
    junk = rng.choice([None, 1, -1, 2 ** 80, True, "", "x" * 300, [], {}, ["a"], [1, 2, 3], "IID", "CLSID"])
    if choice == 0:
        document[rng.choice(["format", "version", "source", "entries", "extra"])] = junk
    elif choice == 1 and entries:
        entries[rng.randrange(len(entries))] = junk
    elif choice == 2 and entries:
        entry = list(entries[rng.randrange(len(entries))])
        entry[rng.randrange(3)] = junk
        entries.append(entry)
    elif choice == 3:
        document.pop(rng.choice(list(document)), None)
    elif choice == 4 and entries:
        entry = entries[rng.randrange(len(entries))]
        entry[0] = entry[0].replace("-", "", rng.randrange(0, 5))
    elif choice == 5:
        entries.extend(entries[: rng.randrange(0, 4)])
    elif choice == 6:
        return rng.choice([[], "text", 5, None, [document]])
    elif choice == 7 and entries:
        entries[rng.randrange(len(entries))][1] = rng.choice(["iid", "GUID", "LIBID", "CLSID", ""])
    elif choice == 8 and entries:
        entries[rng.randrange(len(entries))][2] = rng.choice(["ok_name", "bad name", "1x", "", "x" * 129, "é"])
    return document


def test_fuzz_database_documents():
    rng = random.Random(SEED)
    base = small_database().to_document()
    for _ in range(ITERATIONS):
        document = _mutate_document(rng, json.loads(json.dumps(base)))
        try:
            db = GUIDDatabase.from_document(document)
        except ParseError:
            continue
        assert len(db) >= 1 or document["entries"] == []


def test_fuzz_json_decoder():
    rng = random.Random(SEED)
    samples = [b'{"a": [1, 2, {"b": "c"}]}', b'[[[[]]]]', b'"\\u00e9"', b'{"x": null, "y": true}', b"123"]
    for _ in range(ITERATIONS):
        blob = mutate(rng, rng.choice(samples))
        if rng.random() < 0.3:
            blob = gzip.compress(blob, mtime=0)
            if rng.random() < 0.5:
                blob = mutate(rng, blob)
        try:
            decode_json(blob, max_bytes=4096, max_values=rng.choice([None, None, 0, 1, 3, 8, 100]))
        except ParseError:
            pass


def test_fuzz_gzip_decompression():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        payload = rng.randbytes(rng.randrange(0, 200))
        blob = gzip.compress(payload, mtime=0)
        if rng.random() < 0.3:
            blob += gzip.compress(payload[:10], mtime=0)
        corrupted = mutate(rng, blob) if rng.random() < 0.8 else blob
        limit = rng.randrange(0, 400)
        try:
            out = decompress_capped(corrupted, limit)
        except ParseError:
            continue
        assert len(out) <= limit


# --------------------------------------------------------------------------- names and calls


def test_fuzz_name_normalisation():
    rng = random.Random(SEED)
    names = list(API_SPECS) + ["MessageBoxW", "", "@", "__imp_", "j_", "!"]
    decorations = ["", "__imp_", "_imp_", "j_", "_", "__imp__", "ole32.dll!", "x!"]
    for _ in range(ITERATIONS):
        raw = rng.choice(decorations) + rng.choice(names) + rng.choice(["", "@4", "@20", "@", "@99999", " "])
        if rng.random() < 0.3:
            raw = mutate(rng, raw.encode()).decode("latin-1")
        result = normalize_api_name(raw)
        assert result is None or (result in API_SPECS and result != QUERY_INTERFACE)
        split = split_symbol(raw)
        assert split is None or raw.endswith(split.name)


def _random_arg(rng):
    choice = rng.randrange(4)
    if choice == 0:
        return Arg.const(rng.choice([0x1000, 0x1010, 0x1020, 0x1030, 0x2000, -1, 0, 2 ** 64]))
    if choice == 1:
        return Arg.address_of(f"v{rng.randrange(4)}", rng.choice([0, 0, 8]))
    return Arg.other()


def test_fuzz_call_resolution_and_planning():
    rng = random.Random(SEED)
    db = small_database()
    memory = {0x1000: KNOWN[1], 0x1010: KNOWN[2], 0x1020: KNOWN[3], 0x1030: GUID.from_bytes(bytes(16))}

    def read(address):
        if address == 0x2000:
            raise ParseError("unreadable")
        return memory.get(address)

    apis = list(API_SPECS) + ["Unknown"]
    for _ in range(ITERATIONS):
        calls = []
        for index in range(rng.randrange(0, 8)):
            site = CallSite(0x400000 + index * 0x10, rng.choice(apis),
                            tuple(_random_arg(rng) for _ in range(rng.randrange(0, 9))))
            call = resolve_call(site, read, db)
            if call is not None:
                calls.append(call)
                for arg in call.guids:
                    if arg.role in ("CLSID", "IID", "LIBID"):
                        assert arg.info is None or arg.info.kind == arg.role
                    else:  # service IDs and plain GUIDs take the best name the GUID has
                        assert arg.info is None or arg.info in db.lookup_all(arg.guid)
        first = plan_guid_annotations([], calls)
        assert first == plan_guid_annotations([], list(reversed(calls)))
        assert [a.address for a in first] == sorted({a.address for a in first})


# --------------------------------------------------------------------------- interface and API catalog documents

INTERFACES_DOCUMENT = {
    "format": "com-guid-interfaces", "version": 1, "source": "fuzz",
    "interfaces": [
        ["IFoo", "IUnknown", "11111111-2222-4333-8444-555555555555", [
            ["GetRect", "HRESULT", [["RECT*", "prc", "o"]]],
            ["Open", "HRESULT", [["REFIID", "riid", "k"], ["void**", "ppv", "oc"]]],
            ["Release", "ULONG", []],
        ]],
        ["IBar", "IFoo", "22222222-3333-4444-8555-666666666666", [["Paint", "HRESULT", [["POINT", "pt", ""]]]]],
        ["INoGuid", "", "", [["Ping", "void", []]]],
    ],
    "types": [
        ["MODE", "typedef", "int32_t"],
        ["RECT", "struct", 0, [["int32_t", "left", 0], ["POINT*", "anchor", 0]]],
        ["POINT", "struct", 0, [["int32_t", "x", 0], ["int32_t", "y", 0]]],
    ],
}
APIS_DOCUMENT = {
    "format": "com-guid-apis", "version": 1, "source": "fuzz",
    "apis": [
        ["MyCreate", "my.dll", {"guids": [["CLSID", 0], ["IID", 1], ["IID", 3]], "iid": 1, "out": 2}],
        ["MyOpen", "x.dll", {"guids": [["SID", 0]], "out": 1, "out_interface": "IStream",
                             "extra_outs": [[2, "IBindCtx"]], "multi_qi": [3, 4]}],
        ["MakeStream", "shlwapi.dll", {"guids": [], "returns": "IStream"}],
    ],
}
_JUNK = [None, True, 0, -1, 7, 2 ** 70, "", "x", "IFoo", "int32_t", "1bad", [], [[]], ["a", "b"], [1, 2, 3],
         {}, {"a": 1}, {"guids": 1}, [["IID", 0]], [{"a": 1}], "x" * 200]


def _containers(node, found):
    """Every list and dict inside ``node`` (``node`` included)."""
    if isinstance(node, (list, dict)):
        found.append(node)
        for value in (node if isinstance(node, list) else node.values()):
            _containers(value, found)
    return found


def _mutate_tree(rng, document):
    """Type swaps, truncation, dropped and extra fields anywhere in a JSON-like document."""
    if rng.random() < 0.03:
        return rng.choice(_JUNK)
    for _ in range(rng.randrange(1, 4)):
        container = rng.choice(_containers(document, []))
        choice = rng.randrange(4)
        if isinstance(container, list):
            if choice == 0 and container:  # type swap
                container[rng.randrange(len(container))] = copy.deepcopy(rng.choice(_JUNK))
            elif choice == 1:  # truncation
                del container[rng.randrange(len(container) + 1):]
            elif choice == 2 and container:  # dropped field
                del container[rng.randrange(len(container))]
            else:  # extra field
                container.insert(rng.randrange(len(container) + 1), copy.deepcopy(rng.choice(_JUNK)))
        else:
            keys = list(container)
            if choice == 0 and keys:
                container[rng.choice(keys)] = copy.deepcopy(rng.choice(_JUNK))
            elif choice in (1, 2) and keys:
                del container[rng.choice(keys)]
            else:
                key = rng.choice(["extra", "format", "version", "source", "guids", "out", "iid"])
                container[key] = copy.deepcopy(rng.choice(_JUNK))
    return document


def _long_base_chain(rng):
    """An interface chain deeper than the catalog follows, possibly closed into a cycle."""
    length = rng.randrange(1, 90)
    interfaces = [[f"IChain{n}", f"IChain{n - 1}" if n else "IUnknown", "", [["M", "HRESULT", []]]]
                  for n in range(length)]
    if rng.random() < 0.3:
        interfaces[0][1] = f"IChain{length - 1}"
    return dict(INTERFACES_DOCUMENT, interfaces=interfaces)


def test_fuzz_interface_catalog_documents():
    rng = random.Random(SEED)
    parsed = 0
    for _ in range(ITERATIONS):
        document = _long_base_chain(rng) if rng.random() < 0.1 else _mutate_tree(
            rng, copy.deepcopy(INTERFACES_DOCUMENT))
        try:
            _parse_interfaces(document)
            parsed += 1
        except ParseError:
            pass
        cat = InterfaceCatalog.from_document(document)
        error = cat.error  # never raises
        assert error is None or isinstance(error, str)
        assert cat["IUnknown"] is HANDWRITTEN_VTABLES["IUnknown"] and "IDispatch" in cat
        assert cat.name_for_iid(HANDWRITTEN_VTABLES["IDispatch"].iid) == "IDispatch"
        for name in list(cat)[:20]:
            try:  # building a vtable may fail lazily on a broken base chain, with ParseError only
                vtable = cat[name]
                assert vtable.name == name
                cat.derives_from(name, "IUnknown")
            except ParseError:
                pass
    assert parsed > 0


def test_fuzz_api_catalog_documents():
    rng = random.Random(SEED)
    parsed = 0
    for _ in range(ITERATIONS):
        document = _mutate_tree(rng, copy.deepcopy(APIS_DOCUMENT))
        try:
            _parse_apis(document)
            parsed += 1
        except ParseError:
            pass
        cat = ApiCatalog.from_document(document)
        error = cat.error  # never raises
        assert error is None or isinstance(error, str)
        assert cat["CoCreateInstance"] is HANDWRITTEN_SPECS["CoCreateInstance"]
        for name in cat:
            assert cat[name].name == name
    assert parsed > 0
