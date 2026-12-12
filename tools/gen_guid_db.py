"""Regenerate the bundled databases from win32metadata (development tool; not used at run time).

Usage::

    python tools/gen_guid_db.py WINMD OUTPUT.json.gz [--source TEXT] [--interfaces OUT.json.gz]
                                [--apis-db OUT.json.gz] [--vtables OUT.json] [--apis OUT.json.gz]

``WINMD`` is ``Windows.Win32.winmd`` from the win32metadata project.  The
bundled files were produced from the copy that Microsoft redistributes in the
``windows-bindgen`` crate (MIT OR Apache-2.0); see ``com_guid/data/PROVENANCE.md``.

Extracted are the ``Windows.Win32.Foundation.Metadata.GuidAttribute`` values of

* interface type definitions (kind ``IID``, named after the interface),
* member-less class definitions, i.e. coclasses (kind ``CLSID``),
* ``System.Guid`` constants named ``IID_*``, ``DIID_*``, ``CLSID_*`` or
  ``LIBID_*`` (kind from the prefix, name without it), and
* every other ``System.Guid`` constant (kind ``GUID``, the constant's full
  name such as ``FOLDERID_Startup`` or ``SID_STopLevelBrowser``),

plus the ``PROPERTYKEY``/``DEVPROPKEY`` constants (``PKEY_*``, ``DEVPKEY_*``)
as (format ID, property ID, name) triples.

The all-zero GUID is left out.  Names of one GUID are ordered IID, CLSID,
LIBID, GUID, then type definitions before constants, then alphabetically; the
first becomes the primary name.

``--interfaces`` writes the interface database: every COM interface with its
IID, its base interface and its own methods (parameter C types, names and
``[Out]``/``[ComOutPtr]``/``[Const]`` flags), plus the C definitions of every
struct, union, enum and typedef those signatures reach.  ``--apis-db`` writes
the argument roles of every exported function that takes a GUID (CLSID, IID,
LIBID, service ID, FOLDERID_ ...) or hands out an interface pointer (through an
out-parameter or as its return value).  ``--vtables`` and ``--apis`` write the
snapshots that the tests compare the core's tables with (gzip-compressed, with
mtime 0, when the path ends in ``.gz``).  All JSON output is deterministic for
a given input file.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


def _package() -> str:
    """Name of the plugin package next to this tool (never hard-coded)."""
    root = Path(__file__).resolve().parent.parent
    packages = sorted(p.parent.parent.name for p in root.glob("*/core/guid.py"))
    if len(packages) != 1:
        raise SystemExit(f"expected exactly one plugin package under {root}, found {packages}")
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    return packages[0]


_PKG = _package()
_errors = importlib.import_module(f"{_PKG}.core.errors")
_reader = importlib.import_module(f"{_PKG}.core.reader")
_guid = importlib.import_module(f"{_PKG}.core.guid")
_database = importlib.import_module(f"{_PKG}.core.database")
_storage = importlib.import_module(f"{_PKG}.storage")

ParseError = _errors.ParseError
ByteReader = _reader.ByteReader
GUID = _guid.GUID

MAX_SECTIONS = 96
MAX_STREAMS = 16
MAX_STRING = 4096

# ---------------------------------------------------------------------------- ECMA-335 primitives


def decode_compressed(reader, offset: int) -> Tuple[int, int]:
    """ECMA-335 II.23.2 compressed unsigned integer at ``offset``: ``(value, next offset)``."""
    first = reader.u8(offset)
    if first & 0x80 == 0:
        return first, offset + 1
    if first & 0xC0 == 0x80:
        return ((first & 0x3F) << 8) | reader.u8(offset + 1), offset + 2
    if first & 0xE0 == 0xC0:
        rest = reader.bytes_at(offset + 1, 3)
        return ((first & 0x1F) << 24) | (rest[0] << 16) | (rest[1] << 8) | rest[2], offset + 4
    raise ParseError(f"invalid compressed integer prefix {first:#04x} at {offset:#x}")


@dataclass(frozen=True)
class Coded:
    """A coded index kind: the tables selected by the tag and the tag width (ECMA-335 II.24.2.6)."""

    tables: Tuple[Optional[int], ...]
    bits: int


TYPE_DEF_OR_REF = Coded((0x02, 0x01, 0x1B), 2)
HAS_CONSTANT = Coded((0x04, 0x08, 0x17), 2)
HAS_CUSTOM_ATTRIBUTE = Coded((0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
                              0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B), 5)
HAS_FIELD_MARSHAL = Coded((0x04, 0x08), 1)
HAS_DECL_SECURITY = Coded((0x02, 0x06, 0x20), 2)
MEMBER_REF_PARENT = Coded((0x02, 0x01, 0x1A, 0x06, 0x1B), 3)
HAS_SEMANTICS = Coded((0x14, 0x17), 1)
METHOD_DEF_OR_REF = Coded((0x06, 0x0A), 1)
MEMBER_FORWARDED = Coded((0x04, 0x06), 1)
IMPLEMENTATION = Coded((0x26, 0x23, 0x27), 2)
CUSTOM_ATTRIBUTE_TYPE = Coded((None, None, 0x06, 0x0A, None), 3)
RESOLUTION_SCOPE = Coded((0x00, 0x1A, 0x23, 0x01), 2)
TYPE_OR_METHOD_DEF = Coded((0x02, 0x06), 1)


def decode_coded(value: int, coded: Coded) -> Tuple[int, int]:
    """``(table, 1-based row)`` of a coded index value."""
    tag = value & ((1 << coded.bits) - 1)
    table = coded.tables[tag] if tag < len(coded.tables) else None
    if table is None:
        raise ParseError(f"coded index {value:#x} uses the unused tag {tag}")
    return table, value >> coded.bits


# Column kinds: an int is a fixed width; "S"/"G"/"B" are heap indexes; ("T", table) a table index; a Coded a
# coded index.  Tables 0x03, 0x05, 0x07, 0x13 and 0x16 (pointer tables) are absent from compressed metadata.
SCHEMA = {
    0x00: (2, "S", "G", "G", "G"),
    0x01: (RESOLUTION_SCOPE, "S", "S"),
    0x02: (4, "S", "S", TYPE_DEF_OR_REF, ("T", 0x04), ("T", 0x06)),
    0x04: (2, "S", "B"),
    0x06: (4, 2, 2, "S", "B", ("T", 0x08)),
    0x08: (2, 2, "S"),
    0x09: (("T", 0x02), TYPE_DEF_OR_REF),
    0x0A: (MEMBER_REF_PARENT, "S", "B"),
    0x0B: (1, 1, HAS_CONSTANT, "B"),
    0x0C: (HAS_CUSTOM_ATTRIBUTE, CUSTOM_ATTRIBUTE_TYPE, "B"),
    0x0D: (HAS_FIELD_MARSHAL, "B"),
    0x0E: (2, HAS_DECL_SECURITY, "B"),
    0x0F: (2, 4, ("T", 0x02)),
    0x10: (4, ("T", 0x04)),
    0x11: ("B",),
    0x12: (("T", 0x02), ("T", 0x14)),
    0x14: (2, "S", TYPE_DEF_OR_REF),
    0x15: (("T", 0x02), ("T", 0x17)),
    0x17: (2, "S", "B"),
    0x18: (2, ("T", 0x06), HAS_SEMANTICS),
    0x19: (("T", 0x02), METHOD_DEF_OR_REF, METHOD_DEF_OR_REF),
    0x1A: ("S",),
    0x1B: ("B",),
    0x1C: (2, MEMBER_FORWARDED, "S", ("T", 0x1A)),
    0x1D: (4, ("T", 0x04)),
    0x1E: (4, 4),
    0x1F: (4,),
    0x20: (4, 2, 2, 2, 2, 4, "B", "S", "S"),
    0x21: (4,),
    0x22: (4, 4, 4),
    0x23: (2, 2, 2, 2, 4, "B", "S", "S", "B"),
    0x24: (4, ("T", 0x23)),
    0x25: (4, 4, 4, ("T", 0x23)),
    0x26: (4, "S", "B"),
    0x27: (4, 4, "S", "S", IMPLEMENTATION),
    0x28: (4, 4, "S", IMPLEMENTATION),
    0x29: (("T", 0x02), ("T", 0x02)),
    0x2A: (2, 2, TYPE_OR_METHOD_DEF, "S"),
    0x2B: (METHOD_DEF_OR_REF, "B"),
    0x2C: (("T", 0x2A), TYPE_DEF_OR_REF),
}

TD_INTERFACE = 0x20


class Winmd:
    """Read-only view of the metadata tables of a .winmd (an ECMA-335 PE file)."""

    def __init__(self, data: bytes) -> None:
        self.reader = ByteReader(data)
        self._sections = self._parse_pe()
        self._streams = self._parse_root()
        self._parse_tables()

    # -- PE container

    def _parse_pe(self) -> List[Tuple[int, int, int, int]]:
        r = self.reader
        if r.bytes_at(0, 2) != b"MZ":
            raise ParseError("not a PE file (no MZ header)")
        pe = r.u32(0x3C)
        if r.bytes_at(pe, 4) != b"PE\0\0":
            raise ParseError("not a PE file (no PE signature)")
        coff = pe + 4
        count = r.u16(coff + 2)
        if count > MAX_SECTIONS:
            raise ParseError(f"{count} sections")
        optional = coff + 20
        optional_size = r.u16(coff + 16)
        magic = r.u16(optional)
        if magic == 0x10B:
            directories, directory_count = optional + 96, r.u32(optional + 92)
        elif magic == 0x20B:
            directories, directory_count = optional + 112, r.u32(optional + 108)
        else:
            raise ParseError(f"unknown optional header magic {magic:#x}")
        if directory_count <= 14:
            raise ParseError("no CLI header data directory")
        self._cli_rva, self._cli_size = r.u32(directories + 14 * 8), r.u32(directories + 14 * 8 + 4)
        sections = []
        table = optional + optional_size
        for index in range(count):
            entry = table + 40 * index
            virtual_size, virtual_address = r.u32(entry + 8), r.u32(entry + 12)
            raw_size, raw_pointer = r.u32(entry + 16), r.u32(entry + 20)
            sections.append((virtual_address, max(virtual_size, raw_size), raw_pointer, raw_size))
        return sections

    def _offset(self, rva: int, size: int) -> int:
        for virtual_address, _span, raw_pointer, raw_size in self._sections:
            if virtual_address <= rva and rva + size <= virtual_address + raw_size:  # file-backed part only
                offset = raw_pointer + rva - virtual_address
                self.reader.require(offset, size)
                return offset
        raise ParseError(f"RVA range {rva:#x}+{size:#x} is not backed by file data")

    # -- metadata root and streams

    def _parse_root(self) -> Dict[str, Tuple[int, int]]:
        r = self.reader
        if self._cli_size < 16:
            raise ParseError("CLI header is too small")
        cli = self._offset(self._cli_rva, 16)
        md_rva, md_size = r.u32(cli + 8), r.u32(cli + 12)
        md = self._offset(md_rva, md_size)
        if r.u32(md) != 0x424A5342:
            raise ParseError("bad metadata signature")
        length = r.u32(md + 12)
        if length > 256 or length % 4:
            raise ParseError(f"bad metadata version string length {length}")
        self.version = r.bytes_at(md + 16, length).split(b"\0", 1)[0].decode("ascii", "replace")
        cursor = md + 16 + length
        count = r.u16(cursor + 2)
        if count > MAX_STREAMS:
            raise ParseError(f"{count} metadata streams")
        cursor += 4
        streams: Dict[str, Tuple[int, int]] = {}
        for _ in range(count):
            offset, size = r.u32(cursor), r.u32(cursor + 4)
            name_bytes = r.bytes_at(cursor + 8, min(32, len(r) - cursor - 8))
            end = name_bytes.find(b"\0")
            if end <= 0:
                raise ParseError("bad metadata stream name")
            name = name_bytes[:end].decode("ascii", "replace")
            cursor += 8 + ((end + 1 + 3) & ~3)
            if offset + size > md_size:
                raise ParseError(f"stream {name} lies outside the metadata")
            r.require(md + offset, size)
            streams[name] = (md + offset, size)
        for required in ("#~", "#Strings", "#Blob"):
            if required not in streams:
                raise ParseError(f"no {required} stream")
        return streams

    # -- tables

    def _parse_tables(self) -> None:
        r = self.reader
        start, size = self._streams["#~"]
        heap_sizes = r.u8(start + 6)
        valid = r.u64(start + 8)
        self._string_width = 4 if heap_sizes & 1 else 2
        self._guid_width = 4 if heap_sizes & 2 else 2
        self._blob_width = 4 if heap_sizes & 4 else 2
        cursor = start + 24
        self.rows = [0] * 64
        for table in range(64):
            if valid >> table & 1:
                if table not in SCHEMA:
                    raise ParseError(f"metadata table {table:#x} is not supported")
                self.rows[table] = r.u32(cursor)
                cursor += 4
        if heap_sizes & 0x40:
            cursor += 4
        self._tables: Dict[int, Tuple[int, int, Tuple[int, ...]]] = {}
        for table in range(64):
            if not self.rows[table]:
                continue
            widths = tuple(self._width(column) for column in SCHEMA[table])
            row_size = sum(widths)
            self._tables[table] = (cursor, row_size, widths)
            cursor += row_size * self.rows[table]
        if cursor > start + size:
            raise ParseError("metadata tables run past the #~ stream")

    def _width(self, column) -> int:
        if isinstance(column, int):
            return column
        if column == "S":
            return self._string_width
        if column == "G":
            return self._guid_width
        if column == "B":
            return self._blob_width
        if isinstance(column, tuple):
            return 2 if self.rows[column[1]] < 0x10000 else 4
        largest = max(self.rows[t] if t is not None else 0 for t in column.tables)
        return 2 if largest < (1 << (16 - column.bits)) else 4

    def row(self, table: int, index: int) -> Tuple[int, ...]:
        """Columns of row ``index`` (1-based) as integers."""
        if not 1 <= index <= self.rows[table]:
            raise ParseError(f"row {index} of table {table:#x} does not exist")
        offset, row_size, widths = self._tables[table]
        cursor = offset + (index - 1) * row_size
        values = []
        for width in widths:
            values.append(self.reader.u8(cursor) if width == 1 else
                          self.reader.u16(cursor) if width == 2 else self.reader.u32(cursor))
            cursor += width
        return tuple(values)

    def string(self, index: int) -> str:
        start, size = self._streams["#Strings"]
        if not 0 <= index < size:
            raise ParseError(f"string index {index:#x} is outside the #Strings heap")
        chunk = self.reader.bytes_at(start + index, min(MAX_STRING, size - index))
        end = chunk.find(b"\0")
        if end < 0:
            raise ParseError(f"unterminated string at {index:#x}")
        try:
            return chunk[:end].decode("utf-8")
        except UnicodeDecodeError:
            raise ParseError(f"string at {index:#x} is not UTF-8") from None

    def blob(self, index: int) -> bytes:
        start, size = self._streams["#Blob"]
        if not 0 <= index < size:
            raise ParseError(f"blob index {index:#x} is outside the #Blob heap")
        length, body = decode_compressed(self.reader, start + index)
        if body + length > start + size:
            raise ParseError(f"blob at {index:#x} runs past the #Blob heap")
        return self.reader.bytes_at(body, length)


# ---------------------------------------------------------------------------- GUID extraction

GUID_ATTRIBUTE = ("Windows.Win32.Foundation.Metadata", "GuidAttribute")


def parse_guid_attribute(blob: bytes):
    """The GUID of a ``GuidAttribute(uint, ushort, ushort, byte x 8)`` custom-attribute blob."""
    reader = ByteReader(blob)
    if len(reader) != 20 or reader.u16(0) != 1 or reader.u16(18) != 0:
        raise ParseError("unexpected GuidAttribute blob layout")
    return GUID.from_bytes(blob, 2)


@dataclass(frozen=True)
class TypeInfo:
    index: int
    flags: int
    namespace: str
    name: str
    extends: Tuple[int, int]
    fields: range
    methods: range


@dataclass(frozen=True)
class Record:
    guid: object
    kind: str
    name: str
    origin: str  # "typedef" or "constant"
    namespace: str


class Extractor:
    def __init__(self, md: Winmd) -> None:
        self.md = md
        rows = md.rows
        self.typerefs = {}
        for index in range(1, rows[0x01] + 1):
            _scope, name, namespace = md.row(0x01, index)
            self.typerefs[index] = (md.string(namespace), md.string(name))
        self.types: List[TypeInfo] = []
        raw = [md.row(0x02, index) for index in range(1, rows[0x02] + 1)]
        for position, (flags, name, namespace, extends, field_list, method_list) in enumerate(raw):
            next_fields = raw[position + 1][4] if position + 1 < len(raw) else rows[0x04] + 1
            next_methods = raw[position + 1][5] if position + 1 < len(raw) else rows[0x06] + 1
            self.types.append(TypeInfo(position + 1, flags, md.string(namespace), md.string(name),
                                       decode_coded(extends, TYPE_DEF_OR_REF), range(field_list, next_fields),
                                       range(method_list, next_methods)))
        self.field_owner: Dict[int, TypeInfo] = {}
        for info in self.types:
            for field in info.fields:
                self.field_owner[field] = info
        self.by_name: Dict[Tuple[str, str], TypeInfo] = {(t.namespace, t.name): t for t in self.types}
        self.stats: Counter = Counter()

    def type_name(self, coded_value: int) -> Tuple[str, str]:
        return self.name_of(*decode_coded(coded_value, TYPE_DEF_OR_REF))

    def name_of(self, table: int, index: int) -> Tuple[str, str]:
        if table == 0x01 and index in self.typerefs:
            return self.typerefs[index]
        if table == 0x02 and 1 <= index <= len(self.types):
            info = self.types[index - 1]
            return info.namespace, info.name
        return "", f"table{table:#x}row{index}"

    def guid_constructors(self) -> Set[int]:
        found = set()
        for index in range(1, self.md.rows[0x0A] + 1):
            parent, name, _sig = self.md.row(0x0A, index)
            table, row = decode_coded(parent, MEMBER_REF_PARENT)
            if table == 0x01 and self.typerefs.get(row) == GUID_ATTRIBUTE and self.md.string(name) == ".ctor":
                found.add(index)
        return found

    def is_guid_field(self, field: int) -> bool:
        _flags, _name, signature = self.md.row(0x04, field)
        sig = ByteReader(self.md.blob(signature))
        if len(sig) < 3 or sig.u8(0) != 0x06 or sig.u8(1) != 0x11:
            return False
        coded, _ = decode_compressed(sig, 2)
        return self.type_name(coded) == ("System", "Guid")

    def records(self) -> List[Record]:
        constructors = self.guid_constructors()
        split_symbol = _database.split_symbol
        out: List[Record] = []
        for index in range(1, self.md.rows[0x0C] + 1):
            parent, attribute_type, value = self.md.row(0x0C, index)
            type_table, type_row = decode_coded(attribute_type, CUSTOM_ATTRIBUTE_TYPE)
            if type_table != 0x0A or type_row not in constructors:
                continue
            guid = parse_guid_attribute(self.md.blob(value))
            table, row = decode_coded(parent, HAS_CUSTOM_ATTRIBUTE)
            if table == 0x02:
                if not 1 <= row <= len(self.types):
                    raise ParseError(f"custom attribute {index} names the missing type definition {row}")
                info = self.types[row - 1]
                if info.flags & TD_INTERFACE:
                    kind, origin = "IID", "typedef"
                    self.stats["interfaces"] += 1
                elif not info.fields and not info.methods:
                    kind, origin = "CLSID", "typedef"
                    self.stats["coclasses"] += 1
                else:
                    self.stats["skipped: struct with a GUID"] += 1
                    continue
                name, namespace = info.name, info.namespace
            elif table == 0x04:
                _flags, name_index, _sig = self.md.row(0x04, row)
                symbol = self.md.string(name_index)
                if not self.is_guid_field(row):
                    self.stats["skipped: not a System.Guid field"] += 1
                    continue
                split = split_symbol(symbol)
                if split is None:  # SID_, FOLDERID_, GUID_DEVINTERFACE_, MF_ ...: kind GUID, full name
                    kind, name = "GUID", symbol
                    self.stats["constants other"] += 1
                else:
                    kind, name = split.kind, split.name
                    self.stats[f"constants {symbol.split('_', 1)[0]}_"] += 1
                origin = "constant"
                namespace = self.field_owner[row].namespace if row in self.field_owner else ""
            else:
                self.stats["skipped: other attribute target"] += 1
                continue
            if not _database.is_valid_name(name):
                self.stats["skipped: invalid name"] += 1
                continue
            if guid.is_null:
                self.stats[f"skipped: null GUID ({name if kind == 'GUID' else kind + '_' + name})"] += 1
                continue
            out.append(Record(guid, kind, name, origin, namespace))
        return out


KIND_RANK = {"IID": 0, "CLSID": 1, "LIBID": 2, "GUID": 3}
ORIGIN_RANK = {"typedef": 0, "constant": 1}


def build_database(records: Iterable[Record], source: str, property_keys: Iterable[Tuple[object, int, str]] = ()):
    """Order the names of every GUID (see the module docstring) and build the core database."""
    by_guid: Dict[object, List[Record]] = {}
    for record in records:
        by_guid.setdefault(record.guid, []).append(record)
    db = _database.GUIDDatabase(source=source)
    for guid in sorted(by_guid):
        ordered = sorted(by_guid[guid], key=lambda r: (KIND_RANK[r.kind], ORIGIN_RANK[r.origin], r.name, r.namespace))
        for record in ordered:
            db.add(guid, _database.GUIDInfo(record.name, record.kind))
    for fmtid, pid, name in sorted(property_keys, key=lambda k: (k[0], k[1], k[2])):
        db.add_property_key(fmtid, pid, name)
    return db


_PROPERTY_KEY_TYPES = (("Windows.Win32.Foundation", "PROPERTYKEY"), ("Windows.Win32.UI.Shell.PropertiesSystem",
                                                                    "PROPERTYKEY"),
                       ("Windows.Win32.Devices.Properties", "DEVPROPKEY"), ("Windows.Win32.Foundation", "DEVPROPKEY"))
_PROPERTY_KEY_VALUE = re.compile(r"\{(\d{1,10}), (\d{1,5}), (\d{1,5}), (\d{1,3}), (\d{1,3}), (\d{1,3}), (\d{1,3}), "
                                 r"(\d{1,3}), (\d{1,3}), (\d{1,3}), (\d{1,3})\}, (\d{1,10})")


def parse_property_key(text: str) -> Tuple[object, int]:
    """``"{d1, d2, d3, b0, ..., b7}, pid"`` (a win32metadata ``ConstantAttribute``) -> ``(GUID, pid)``."""
    match = _PROPERTY_KEY_VALUE.fullmatch(text.strip())
    if match is None:
        raise ParseError(f"unexpected property key constant {text[:80]!r}")
    numbers = [int(group) for group in match.groups()]
    if numbers[0] > 0xFFFFFFFF or numbers[1] > 0xFFFF or numbers[2] > 0xFFFF or any(b > 0xFF for b in numbers[3:11]) \
            or numbers[11] > 0xFFFFFFFF:
        raise ParseError(f"property key constant out of range: {text[:80]!r}")
    return GUID(numbers[0], numbers[1], numbers[2], bytes(numbers[3:11])), numbers[11]


def parse_string_attribute(blob: bytes) -> str:
    """The single string argument of a custom-attribute blob (``01 00 <len> <utf-8> 00 00``)."""
    reader = ByteReader(blob)
    if len(reader) < 4 or reader.u16(0) != 1:
        raise ParseError("unexpected custom attribute blob")
    length, offset = decode_compressed(reader, 2)
    try:
        return reader.bytes_at(offset, length).decode("utf-8")
    except UnicodeDecodeError:
        raise ParseError("custom attribute string is not UTF-8") from None


class Attributes:
    """Custom attributes by target: ``(table, row) -> {attribute type name: value blob}``."""

    def __init__(self, extractor: Extractor) -> None:
        md = extractor.md
        constructors: Dict[int, str] = {}
        for index in range(1, md.rows[0x0A] + 1):
            parent, name, _sig = md.row(0x0A, index)
            table, row = decode_coded(parent, MEMBER_REF_PARENT)
            if table == 0x01 and md.string(name) == ".ctor" and row in extractor.typerefs:
                constructors[index] = extractor.typerefs[row][1]
        self.by_target: Dict[Tuple[int, int], Dict[str, int]] = {}
        self._md = md
        for index in range(1, md.rows[0x0C] + 1):
            parent, attribute_type, value = md.row(0x0C, index)
            type_table, type_row = decode_coded(attribute_type, CUSTOM_ATTRIBUTE_TYPE)
            if type_table != 0x0A or type_row not in constructors:
                continue
            target = decode_coded(parent, HAS_CUSTOM_ATTRIBUTE)
            self.by_target.setdefault(target, {})[constructors[type_row]] = value

    def names(self, table: int, row: int) -> Dict[str, int]:
        return self.by_target.get((table, row), {})

    def has(self, table: int, row: int, name: str) -> bool:
        return name in self.names(table, row)

    def blob(self, table: int, row: int, name: str) -> Optional[bytes]:
        value = self.names(table, row).get(name)
        return None if value is None else self._md.blob(value)


def property_keys(extractor: Extractor, attributes: Attributes) -> List[Tuple[object, int, str]]:
    """``(fmtid, pid, name)`` of every ``PROPERTYKEY``/``DEVPROPKEY`` constant with a ``ConstantAttribute``."""
    md = extractor.md
    found = []
    for (table, row), names in sorted(attributes.by_target.items()):
        if table != 0x04 or "ConstantAttribute" not in names:
            continue
        _flags, name_index, signature = md.row(0x04, row)
        sig = ByteReader(md.blob(signature))
        if len(sig) < 3 or sig.u8(0) != 0x06 or sig.u8(1) != 0x11:
            continue
        coded, _ = decode_compressed(sig, 2)
        if extractor.type_name(coded) not in _PROPERTY_KEY_TYPES:
            continue
        name = md.string(name_index)
        if not _database.is_valid_name(name):
            extractor.stats["skipped: property key with an invalid name"] += 1
            continue
        fmtid, pid = parse_property_key(parse_string_attribute(attributes.blob(0x04, row, "ConstantAttribute")))
        if fmtid.is_null:
            extractor.stats["skipped: property key with a null format ID"] += 1
            continue
        found.append((fmtid, pid, name))
        extractor.stats["property keys"] += 1
    return found


# ---------------------------------------------------------------------------- C types of signatures

#: C and C++ keywords (and Binary Ninja parser keywords) that cannot be parameter or member names.
C_KEYWORDS = frozenset("""
    alignas alignof asm auto bool break case catch char char16_t char32_t class const constexpr const_cast
    continue decltype default delete do double dynamic_cast else enum explicit export extern false float for
    friend goto if inline int long mutable namespace new noexcept nullptr operator private protected public
    register reinterpret_cast restrict return short signed sizeof static static_assert static_cast struct switch
    template this thread_local throw true try typedef typeid typename union unsigned using virtual void volatile
    wchar_t while __int8 __int16 __int32 __int64 __ptr32 __ptr64 __stdcall __cdecl __fastcall __thiscall
    __packed __padding __convention __pure __noreturn __offset
""".split())

_PRIMITIVE_SPELLING = {0x01: "void", 0x02: "uint8_t", 0x03: "wchar16", 0x04: "int8_t", 0x05: "uint8_t",
                       0x06: "int16_t", 0x07: "uint16_t", 0x08: "int32_t", 0x09: "uint32_t", 0x0A: "int64_t",
                       0x0B: "uint64_t", 0x0C: "float", 0x0D: "double", 0x18: "void*", 0x19: "void*"}
MAX_TYPE_DEPTH = 32
MAX_ARRAY = 1 << 20
_ARCH_X64 = 2


def safe_identifier(name: str, taken: Set[str]) -> str:
    """``name`` as a C identifier that is no keyword and not in ``taken`` (which it is added to)."""
    text = re.sub(r"[^A-Za-z0-9_]", "_", name) or "p"
    if text[0].isdigit():
        text = "_" + text
    if text in C_KEYWORDS or text == "This":
        text += "_"
    base, number = text, 2
    while text in taken:
        text = f"{base}{number}"
        number += 1
    taken.add(text)
    return text


class TypeModel:
    """C spellings of signature types and the catalog of named types they reach.

    Spellings are a name followed by ``*``s (``HRESULT``, ``IWbemServices**``,
    ``RECT*``): primitive names, ``GUID``, interface names and names of
    :attr:`catalog`.  Catalog entries are ``["typedef", spelling]`` (enums,
    native typedefs and function pointers), or ``["struct"|"union", packing,
    [[spelling, member name, array count], ...]]``.
    """

    def __init__(self, extractor: Extractor, attributes: Attributes) -> None:
        self.x = extractor
        self.md = extractor.md
        self.attrs = attributes
        md = self.md
        self.nested_parent: Dict[int, int] = {}
        for index in range(1, md.rows[0x29] + 1):
            nested, enclosing = md.row(0x29, index)
            self.nested_parent[nested] = enclosing
        self.packing: Dict[int, int] = {}
        for index in range(1, md.rows[0x0F] + 1):
            packing, _size, parent = md.row(0x0F, index)
            self.packing[parent] = packing
        self.catalog: Dict[str, list] = {}
        self.names: Dict[int, str] = {}
        self._children_of: Optional[Dict[int, List[int]]] = None
        self._assign_names()
        self._in_progress: Set[str] = set()

    # -- names

    def _architectures(self, info: TypeInfo) -> int:
        blob = self.attrs.blob(0x02, info.index, "SupportedArchitectureAttribute")
        if blob is None or len(blob) < 6:
            return 0xFF
        return ByteReader(blob).u32(2)

    def _assign_names(self) -> None:
        groups: Dict[str, List[TypeInfo]] = {}
        for info in self.x.types:
            if info.index in self.nested_parent or info.name in ("<Module>", "Apis"):
                continue
            groups.setdefault(info.name, []).append(info)
        for name, infos in groups.items():
            # Architecture variants of one type share a name; the x64 variant (or the first) is used.  Distinct
            # types of different namespaces keep the plain name for the first namespace in sort order.
            infos.sort(key=lambda t: (not self._architectures(t) & _ARCH_X64, t.namespace, t.index))
            taken_namespaces: Dict[str, str] = {}
            for position, info in enumerate(infos):
                if position == 0:
                    self.names[info.index] = name
                    taken_namespaces[info.namespace] = name
                elif info.namespace in taken_namespaces:
                    self.names[info.index] = taken_namespaces[info.namespace]  # an architecture variant
                else:
                    qualified = f"{name}_{info.namespace.rsplit('.', 1)[-1]}"
                    self.names[info.index] = qualified
                    taken_namespaces[info.namespace] = qualified
        for info in self.x.types:
            if info.index in self.nested_parent:
                self.names[info.index] = self._nested_name(info.index, 0)

    def _nested_name(self, index: int, depth: int) -> str:
        if depth > MAX_TYPE_DEPTH:
            raise ParseError(f"nested type chain of type definition {index} is too deep")
        info = self._type(index)
        parent = self.nested_parent.get(index)
        if parent is None:
            return self.names.get(index, info.name)
        return f"{self._nested_name(parent, depth + 1)}_{info.name}"

    def _type(self, index: int) -> TypeInfo:
        if not 1 <= index <= len(self.x.types):
            raise ParseError(f"type definition {index} does not exist")
        return self.x.types[index - 1]

    def resolve(self, coded: int) -> Tuple[Optional[TypeInfo], Tuple[str, str]]:
        """The type definition a TypeDefOrRef coded index names (``None`` for types of other files)."""
        table, row = decode_coded(coded, TYPE_DEF_OR_REF)
        if table == 0x02:
            info = self._type(row)
            return info, (info.namespace, info.name)
        if table == 0x01:
            namespace, name = self.x.typerefs.get(row, ("", ""))
            return self._typeref(row, 0), (namespace, name)
        return None, ("", f"table{table:#x}row{row}")

    def _typeref(self, row: int, depth: int) -> Optional[TypeInfo]:
        """The type definition of TypeRef ``row``; nested types are found among their enclosing type's children."""
        if depth > MAX_TYPE_DEPTH:
            raise ParseError(f"nested type reference chain of TypeRef {row} is too deep")
        namespace, name = self.x.typerefs.get(row, ("", ""))
        scope, _name, _namespace = self.md.row(0x01, row)
        scope_table, scope_row = decode_coded(scope, RESOLUTION_SCOPE)
        if scope_table != 0x01:
            return self.x.by_name.get((namespace, name))
        parent = self._typeref(scope_row, depth + 1)
        if parent is None:
            return None
        for child in self._children(parent.index):
            if self._type(child).name == name:
                return self._type(child)
        return None

    def _children(self, index: int) -> List[int]:
        if self._children_of is None:
            children: Dict[int, List[int]] = {}
            for child, enclosing in sorted(self.nested_parent.items()):
                children.setdefault(enclosing, []).append(child)
            self._children_of = children
        return self._children_of.get(index, [])

    def is_interface(self, info: Optional[TypeInfo]) -> bool:
        return info is not None and bool(info.flags & TD_INTERFACE)

    def _base(self, info: TypeInfo) -> Tuple[str, str]:
        try:
            return self.x.name_of(*info.extends)
        except ParseError:
            return ("", "")

    # -- spelling

    def spell(self, sig: ByteReader, offset: int, depth: int = 0) -> Tuple[str, int]:
        """C spelling of the signature type at ``offset`` and the offset after it."""
        if depth > MAX_TYPE_DEPTH:
            raise ParseError("signature type is nested too deeply")
        element = sig.u8(offset)
        offset += 1
        while element in (0x1F, 0x20):  # custom modifiers
            _coded, offset = decode_compressed(sig, offset)
            element = sig.u8(offset)
            offset += 1
        if element in _PRIMITIVE_SPELLING:
            return _PRIMITIVE_SPELLING[element], offset
        if element == 0x0F:  # pointer
            inner, offset = self.spell(sig, offset, depth + 1)
            return inner + "*", offset
        if element == 0x1D:  # single-dimensional array: passed as a pointer
            inner, offset = self.spell(sig, offset, depth + 1)
            return inner + "*", offset
        if element == 0x1B:  # function pointer: skip the method signature
            sig.u8(offset)  # the calling convention byte (read for its bounds check)
            count, offset = decode_compressed(sig, offset + 1)
            for _ in range(count + 1):
                _text, offset = self.spell(sig, offset, depth + 1)
            return "void*", offset
        if element in (0x11, 0x12):
            coded, offset = decode_compressed(sig, offset)
            info, (namespace, name) = self.resolve(coded)
            return self.named(info, namespace, name, depth), offset
        raise ParseError(f"unsupported signature element {element:#x}")

    def named(self, info: Optional[TypeInfo], namespace: str, name: str, depth: int = 0) -> str:
        if (namespace, name) == ("System", "Guid"):
            return "GUID"
        if info is None:
            self.x.stats["types: unresolved references"] += 1
            return "void*"
        c_name = self.names.get(info.index, info.name)
        if self.is_interface(info):
            return c_name + "*"
        base = self._base(info)
        if base == ("System", "MulticastDelegate"):
            self.catalog.setdefault(c_name, ["typedef", "void*"])
            return c_name
        self.define(info, c_name, depth)
        return c_name

    def _field_signature(self, field: int) -> ByteReader:
        _flags, _name, signature = self.md.row(0x04, field)
        sig = ByteReader(self.md.blob(signature))
        if len(sig) < 2 or sig.u8(0) != 0x06:
            raise ParseError(f"field {field} has no field signature")
        return sig

    def _member(self, field: int, depth: int) -> Tuple[str, int]:
        """Spelling and array count (0: no array) of a field."""
        sig = self._field_signature(field)
        offset = 1
        element = sig.u8(offset)
        if element == 0x14:  # ELEMENT_TYPE_ARRAY: type, rank, sizes, lower bounds
            spelling, offset = self.spell(sig, offset + 1, depth + 1)
            rank, offset = decode_compressed(sig, offset)
            sizes, offset = decode_compressed(sig, offset)
            count = 1
            for _ in range(sizes):
                size, offset = decode_compressed(sig, offset)
                count *= max(size, 1)
            if rank < 1 or count > MAX_ARRAY:
                raise ParseError(f"field {field} has an unsupported array shape")
            return spelling, count
        spelling, _offset = self.spell(sig, offset, depth + 1)
        return spelling, 0

    def define(self, info: TypeInfo, c_name: str, depth: int = 0) -> None:
        """Add ``c_name`` (and every type its definition names) to :attr:`catalog`."""
        if c_name in self.catalog or c_name in self._in_progress:
            return
        if depth > MAX_TYPE_DEPTH:
            raise ParseError(f"type {c_name} is nested too deeply")
        self._in_progress.add(c_name)
        try:
            base = self._base(info)
            instance_fields = [f for f in info.fields if not self.md.row(0x04, f)[0] & 0x10]  # not static
            if base == ("System", "Enum"):
                value = next((f for f in instance_fields if self.md.string(self.md.row(0x04, f)[1]) == "value__"),
                             None)
                underlying = self._member(value, depth)[0] if value is not None else "int32_t"
                self.catalog[c_name] = ["typedef", underlying]
                return
            native = (self.attrs.has(0x02, info.index, "NativeTypedefAttribute")
                      or self.attrs.has(0x02, info.index, "MetadataTypedefAttribute"))
            if native and len(instance_fields) == 1:
                spelling, count = self._member(instance_fields[0], depth)
                self.catalog[c_name] = ["typedef", spelling if not count else spelling + "*"]
                return
            kind = "union" if info.flags & 0x18 == 0x10 else "struct"
            members = []
            taken: Set[str] = set()
            for field in instance_fields:
                spelling, count = self._member(field, depth)
                member = safe_identifier(self.md.string(self.md.row(0x04, field)[1]), taken)
                members.append([spelling, member, count])
            if not members:
                members = [["uint8_t", "_unused", 0]]
            self.catalog[c_name] = [kind, self.packing.get(info.index, 0), members]
        finally:
            self._in_progress.discard(c_name)

    # -- methods

    def parameters(self, method: int) -> Tuple[str, List[List[str]]]:
        """Return spelling and ``[[spelling, name, flags], ...]`` of a method (flags: ``o`` out, ``c``
        ComOutPtr, ``k`` const)."""
        md = self.md
        _rva, _impl, _flags, _name, signature, param_list = md.row(0x06, method)
        next_params = md.row(0x06, method + 1)[5] if method + 1 <= md.rows[0x06] else md.rows[0x08] + 1
        params_by_sequence: Dict[int, Tuple[int, int]] = {}
        for param in range(param_list, next_params):
            pflags, sequence, param_name = md.row(0x08, param)
            params_by_sequence[sequence] = (param, pflags)
        sig = ByteReader(md.blob(signature))
        count, offset = decode_compressed(sig, 1)
        ret, offset = self.spell(sig, offset)
        params = []
        taken: Set[str] = set()
        for position in range(count):
            spelling, offset = self.spell(sig, offset)
            param, pflags = params_by_sequence.get(position + 1, (0, 0))
            raw_name = md.string(md.row(0x08, param)[2]) if param else f"p{position}"
            flags = ""
            if pflags & 0x2:
                flags += "o"
            if param and self.attrs.has(0x08, param, "ComOutPtrAttribute"):
                flags += "c"
            if param and self.attrs.has(0x08, param, "ConstAttribute"):
                flags += "k"
            if spelling == "GUID*" and "k" in flags and "o" not in flags:
                lowered = raw_name.lower()
                spelling = "REFCLSID" if "clsid" in lowered else "REFIID" if "iid" in lowered else "REFGUID"
            params.append([spelling, safe_identifier(raw_name, taken), flags])
        return ret, params


def interface_database(extractor: Extractor, db, source: str) -> dict:
    """The ``com-guid-interfaces`` document: every interface with its own methods, and the type catalog."""
    attributes = Attributes(extractor)
    model = TypeModel(extractor, attributes)
    bases: Dict[int, Tuple[Optional[TypeInfo], Tuple[str, str]]] = {}
    for index in range(1, extractor.md.rows[0x09] + 1):
        cls, interface = extractor.md.row(0x09, index)
        bases.setdefault(cls, model.resolve(interface))
    guid_of: Dict[int, object] = {}
    for (table, row), names in attributes.by_target.items():
        if table == 0x02 and "GuidAttribute" in names:
            guid_of[row] = parse_guid_attribute(attributes.blob(0x02, row, "GuidAttribute"))
    interfaces = []
    for info in extractor.types:
        if not info.flags & TD_INTERFACE:
            continue
        name = model.names.get(info.index, info.name)
        base_info, (base_namespace, base_name) = bases.get(info.index, (None, ("", "")))
        base = model.names.get(base_info.index, base_name) if base_info is not None else (base_name or "")
        methods = []
        taken: Set[str] = set()
        for method in info.methods:
            method_name = safe_identifier(extractor.md.string(extractor.md.row(0x06, method)[3]), taken)
            ret, params = model.parameters(method)
            methods.append([method_name, ret, params])
        guid = guid_of.get(info.index)
        interfaces.append([name, base, guid.to_string(braces=False) if guid is not None else "", methods])
        extractor.stats["interfaces with methods"] += 1
    interfaces.sort(key=lambda entry: entry[0])
    types = [[name] + definition for name, definition in sorted(model.catalog.items())]
    extractor.stats["catalog types"] = len(types)
    return {"format": "com-guid-interfaces", "version": 1, "source": source, "interfaces": interfaces,
            "types": types}


# ---------------------------------------------------------------------------- exported function roles

_ROLE_HINTS = (("clsid", "CLSID"), ("libid", "LIBID"), ("service", "SID"), ("iid", "IID"))


def _guid_role(function: str, name: str) -> str:
    lowered = name.lower()
    for hint, role in _ROLE_HINTS:
        if hint in lowered:
            return role
    if lowered in ("guid", "rguid") and "typelib" in function.lower():
        return "LIBID"
    return "GUID"


def api_database(extractor: Extractor, source: str) -> dict:
    """The ``com-guid-apis`` document: argument roles of every exported function that takes a GUID (a CLSID,
    IID, LIBID, service ID, FOLDERID_ or any other ``const GUID*``), or hands out an interface pointer
    through an out-parameter or as its return value.

    A role is ``[role, index]``; ``out`` is the ``void**`` ``[ComOutPtr]`` argument (its interface is
    the IID argument before it) or else the first ``IFoo**`` out-argument; further ``IFoo**``
    out-arguments are ``extra_outs``; ``multi_qi`` is ``[count index, MULTI_QI* index]``; ``returns``
    is the interface of an ``IFoo*`` return value (``SHCreateMemStream``).
    """
    attributes = Attributes(extractor)
    model = TypeModel(extractor, attributes)
    md = extractor.md
    modules: Dict[int, str] = {}
    for index in range(1, md.rows[0x1C] + 1):
        _flags, forwarded, _import_name, scope = md.row(0x1C, index)
        table, row = decode_coded(forwarded, MEMBER_FORWARDED)
        if table == 0x06 and 1 <= scope <= md.rows[0x1A]:
            modules[row] = md.string(md.row(0x1A, scope)[0]).lower()
    interfaces = {model.names.get(t.index, t.name) for t in extractor.types if t.flags & TD_INTERFACE}
    apis = {}
    for info in extractor.types:
        if info.name != "Apis":
            continue
        for method in info.methods:
            name = md.string(md.row(0x06, method)[3])
            try:
                ret, params = model.parameters(method)
            except ParseError:
                extractor.stats["apis: unreadable signatures"] += 1
                continue
            spec = _api_spec(name, params, interfaces, ret)
            if spec is not None and name not in apis:
                apis[name] = [modules.get(method, ""), spec]
    extractor.stats["apis with COM roles"] = len(apis)
    return {"format": "com-guid-apis", "version": 1, "source": source,
            "apis": [[name] + apis[name] for name in sorted(apis)]}


def _api_spec(function: str, params: Sequence[Sequence[str]], interfaces: Set[str],
              ret: str = "") -> Optional[dict]:
    """The roles of one exported function, or ``None`` when it takes no GUID and hands out no interface.

    ``ret`` is the spelling of the return type; ``IFoo*`` with ``IFoo`` an interface becomes ``returns``.
    """
    guids: List[List[object]] = []
    out: Optional[int] = None
    out_interface: Optional[str] = None
    extra_outs: List[List[object]] = []
    multi_qi: Optional[List[int]] = None
    for index, (spelling, name, flags) in enumerate(params):
        if spelling in ("REFIID", "REFCLSID", "REFGUID") or (spelling == "GUID*" and "o" not in flags):
            guids.append([_guid_role(function, name), index])
        elif spelling == "void**" and "c" in flags and out is None:
            out = index
        elif spelling == "MULTI_QI*" and index > 0 and params[index - 1][0] == "uint32_t":
            multi_qi = [index - 1, index]
    if out is None:  # a void** that follows an IID argument receives that interface ([ComOutPtr] is not always set)
        riids = [i for role, i in guids if role == "IID"]
        if riids:
            out = next((i for i, (s, _n, _f) in enumerate(params) if s == "void**" and i > riids[-1]), None)
    interface_outs = [(i, s[:-2]) for i, (s, _n, flags) in enumerate(params)
                      if s.endswith("**") and s.count("*") == 2 and s[:-2] in interfaces and "o" in flags]
    if out is None and interface_outs:
        out, out_interface = interface_outs.pop(0)
    extra_outs = [[i, interface] for i, interface in interface_outs]
    returns = ret[:-1] if ret.endswith("*") and ret.count("*") == 1 and ret[:-1] in interfaces else None
    if not guids and out is None and multi_qi is None and returns is None:
        return None
    spec: dict = {"guids": guids}
    if returns is not None:
        spec["returns"] = returns
    if out is not None:
        spec["out"] = out
        if out_interface:
            spec["out_interface"] = out_interface
        elif guids:
            riids = [i for role, i in guids if role == "IID" and i < out]
            if riids:
                spec["iid"] = riids[-1]
    if extra_outs:
        spec["extra_outs"] = extra_outs
    if multi_qi is not None:
        spec["multi_qi"] = multi_qi
    return spec



def database_stats(db) -> Dict[str, object]:
    versions: Counter = Counter()
    variants: Counter = Counter()
    min_distinct = 16
    multi = 0
    for guid, infos in db.items():
        variants[guid.variant] += 1
        if guid.variant == _guid.VARIANT_RFC4122:
            versions[guid.version] += 1
            min_distinct = min(min_distinct, len(set(guid.to_bytes())))
        if len(infos) > 1:
            multi += 1
    return {
        "guids": len(db),
        "names": db.entry_count,
        "names per kind": db.kind_counts(),
        "guids with several names": multi,
        "variants": dict(sorted(variants.items())),
        "rfc4122 versions": dict(sorted(versions.items())),
        "min distinct bytes (rfc4122)": min_distinct,
        "null guid present": any(g.is_null for g in db),
        "longest name": max((len(i.name) for _g, infos in db.items() for i in infos), default=0),
    }


# ---------------------------------------------------------------------------- vtable snapshot

_ELEMENT_ABI = {0x01: "void", 0x02: "1", 0x03: "2", 0x04: "1", 0x05: "1", 0x06: "2", 0x07: "2", 0x08: "4",
                0x09: "4", 0x0A: "8", 0x0B: "8", 0x0C: "f4", 0x0D: "f8", 0x18: "ptr", 0x19: "ptr"}


class VtableReader:
    """Method lists of interfaces with ABI size classes (``ptr``, ``1``, ``2``, ``4``, ``8``, ``struct:NAME``)."""

    def __init__(self, extractor: Extractor) -> None:
        self.x = extractor
        self.md = extractor.md
        self.bases: Dict[int, List[Tuple[str, str]]] = {}
        for index in range(1, self.md.rows[0x09] + 1):
            cls, interface = self.md.row(0x09, index)
            self.bases.setdefault(cls, []).append(extractor.type_name(interface))

    def _value_abi(self, namespace: str, name: str, depth: int = 0) -> str:
        info = self.x.by_name.get((namespace, name))
        if info is None or depth > 4:
            return f"struct:{name}"
        if self.x.name_of(*info.extends) == ("System", "Enum"):
            for field in info.fields:  # the instance field "value__" carries the underlying type
                flags, field_name, signature = self.md.row(0x04, field)
                if self.md.string(field_name) == "value__":
                    return self._abi(ByteReader(self.md.blob(signature)), 1, depth + 1)[0]
        if len(info.fields) == 1:  # win32metadata native typedef (HRESULT, BSTR, PWSTR, BOOL, ...)
            _flags, _name, signature = self.md.row(0x04, info.fields[0])
            inner = self._abi(ByteReader(self.md.blob(signature)), 1, depth + 1)[0]
            if not inner.startswith("struct:"):  # a struct wrapping one union (VARIANT) stays a struct
                return inner
        return f"struct:{name}"

    def _abi(self, sig, offset: int, depth: int = 0) -> Tuple[str, int]:
        element = sig.u8(offset)
        offset += 1
        while element in (0x1F, 0x20):  # custom modifiers
            _coded, offset = decode_compressed(sig, offset)
            element = sig.u8(offset)
            offset += 1
        if element in _ELEMENT_ABI:
            return _ELEMENT_ABI[element], offset
        if element == 0x0F:  # pointer
            _inner, offset = self._abi(sig, offset, depth)
            return "ptr", offset
        if element == 0x12:  # class: interfaces are passed as pointers
            _coded, offset = decode_compressed(sig, offset)
            return "ptr", offset
        if element == 0x11:  # value type
            coded, offset = decode_compressed(sig, offset)
            namespace, name = self.x.type_name(coded)
            return self._value_abi(namespace, name, depth), offset
        raise ParseError(f"unsupported signature element {element:#x}")

    def interface(self, name: str) -> Optional[dict]:
        matches = [t for t in self.x.types if t.name == name and t.flags & TD_INTERFACE]
        if len(matches) != 1:
            return None
        info = matches[0]
        methods = []
        for method in info.methods:
            _rva, _impl, _flags, method_name, signature, param_list = self.md.row(0x06, method)
            next_params = (self.md.row(0x06, method + 1)[5] if method + 1 <= self.md.rows[0x06]
                           else self.md.rows[0x08] + 1)
            names = {}
            for param in range(param_list, next_params):
                _pflags, sequence, param_name = self.md.row(0x08, param)
                names[sequence] = self.md.string(param_name)
            sig = ByteReader(self.md.blob(signature))
            count, offset = decode_compressed(sig, 1)
            ret, offset = self._abi(sig, offset)
            params = []
            for position in range(count):
                abi, offset = self._abi(sig, offset)
                params.append([names.get(position + 1, f"p{position}"), abi])
            methods.append({"name": self.md.string(method_name), "return": ret, "params": params})
        bases = self.bases.get(info.index, [])
        return {"namespace": info.namespace, "base": bases[0][1] if bases else None, "methods": methods}

    def functions(self, names: Iterable[str]) -> Dict[str, dict]:
        """Parameter lists and return ABI of the exported functions ``names`` (methods of the ``Apis`` classes)."""
        wanted = set(names)
        found: Dict[str, dict] = {}
        for info in self.x.types:
            if info.name != "Apis":
                continue
            for method in info.methods:
                _rva, _impl, _flags, method_name, signature, param_list = self.md.row(0x06, method)
                name = self.md.string(method_name)
                if name not in wanted:
                    continue
                next_params = (self.md.row(0x06, method + 1)[5] if method + 1 <= self.md.rows[0x06]
                               else self.md.rows[0x08] + 1)
                names_by_sequence = {}
                for param in range(param_list, next_params):
                    _pflags, sequence, param_name = self.md.row(0x08, param)
                    names_by_sequence[sequence] = self.md.string(param_name)
                sig = ByteReader(self.md.blob(signature))
                count, offset = decode_compressed(sig, 1)
                ret, offset = self._abi(sig, offset)
                params = []
                for position in range(count):
                    abi, offset = self._abi(sig, offset)
                    params.append([names_by_sequence.get(position + 1, f"p{position}"), abi])
                found[name] = {"namespace": info.namespace, "params": params, "ret": ret}
        return found


# ---------------------------------------------------------------------------- command line


def _write_document(path: Path, document: dict) -> bytes:
    """Write ``document`` like the plugin does (compact ASCII JSON, gzip for ``.gz``); returns the JSON bytes."""
    jsonio = importlib.import_module(f"{_PKG}.core.jsonio")
    data = jsonio.encode_json(document, compress=False)
    _storage.write_file_atomic(path, jsonio.encode_json(document, compress=True) if path.suffix == ".gz" else data)
    return data


def _write_snapshot(path: Path, snapshot: dict) -> None:
    """Write a test snapshot as indented, sorted JSON with LF line ends; gzip (level 9, mtime 0) for ``.gz``."""
    data = (json.dumps(snapshot, indent=1, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(gzip.compress(data, compresslevel=9, mtime=0) if path.suffix == ".gz" else data)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("winmd", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--source", default=None, help="text stored in the databases' source field")
    parser.add_argument("--interfaces", type=Path, default=None, help="also write the interface database here")
    parser.add_argument("--apis-db", type=Path, default=None, help="also write the API role database here")
    parser.add_argument("--vtables", type=Path, default=None,
                        help="also write the snapshot of the hand-written vtables here")
    parser.add_argument("--apis", type=Path, default=None, help="also write the API_SPECS parameter snapshot here")
    args = parser.parse_args(argv)

    blob = args.winmd.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    md = Winmd(blob)
    extractor = Extractor(md)
    records = extractor.records()
    keys = property_keys(extractor, Attributes(extractor))
    source = args.source or f"win32metadata {args.winmd.name} sha256:{digest}"
    db = build_database(records, source, keys)
    _storage.save_database(db, args.output)
    document = db.to_bytes(compress=False)
    print(f"{args.winmd}: metadata {md.version}, sha256 {digest}")
    for key, value in database_stats(db).items():
        print(f"  {key}: {value}")
    print(f"wrote {args.output}: {args.output.stat().st_size} bytes; JSON document {len(document)} bytes, "
          f"sha256 {hashlib.sha256(document).hexdigest()}")

    if args.interfaces is not None:
        data = _write_document(args.interfaces, interface_database(extractor, db, source))
        print(f"wrote {args.interfaces}: {args.interfaces.stat().st_size} bytes; JSON document {len(data)} bytes, "
              f"sha256 {hashlib.sha256(data).hexdigest()}")
    if args.apis_db is not None:
        data = _write_document(args.apis_db, api_database(extractor, source))
        print(f"wrote {args.apis_db}: {args.apis_db.stat().st_size} bytes; JSON document {len(data)} bytes, "
              f"sha256 {hashlib.sha256(data).hexdigest()}")
    for key, value in sorted(extractor.stats.items()):
        print(f"  {key}: {value}")

    if args.vtables is not None:
        vtable = importlib.import_module(f"{_PKG}.core.vtable")
        reader = VtableReader(extractor)
        snapshot = {"source": source, "interfaces": {}}
        for name in sorted(vtable.HANDWRITTEN_VTABLES):
            described = reader.interface(name)
            if described is None:
                raise SystemExit(f"interface {name} not found exactly once in {args.winmd}")
            iids = [guid for guid, info in db.find_name(name) if info.kind == "IID"]
            described["iid"] = str(iids[0]) if iids else None
            snapshot["interfaces"][name] = described
        _write_snapshot(args.vtables, snapshot)
        print(f"wrote {args.vtables}: {len(snapshot['interfaces'])} interfaces")

    if args.apis is not None:
        comcalls = importlib.import_module(f"{_PKG}.core.comcalls")
        wanted = [name for name in comcalls.API_SPECS if name != comcalls.QUERY_INTERFACE]
        functions = VtableReader(extractor).functions(wanted)
        snapshot = {"source": source, "functions": functions, "missing": sorted(set(wanted) - set(functions))}
        _write_snapshot(args.apis, snapshot)
        print(f"wrote {args.apis}: {len(functions)} functions; not in the metadata: {snapshot['missing']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
