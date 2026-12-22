"""GUID name database: what an IID, CLSID, LIBID or other GUID is called.

The bundled database (``data/guids.json.gz``) was extracted from the
win32metadata project's ``Windows.Win32.winmd``; ``data/supplement.json``
adds curated GUIDs and ProgIDs that win32metadata does not have; see
``data/PROVENANCE.md``.  Users can add their own files in the same format::

    {"format": "com-guid-database", "version": 1, "source": "free text",
     "entries": [["DC12A687-737F-11CF-884D-00AA004B2E24", "IID", "IWbemLocator"], ...],
     "propertykeys": [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", 2, "PKEY_Title"], ...],
     "progids": [["WScript.Shell", "72C24DD5-D70A-438B-8A42-98424B88AFB8"], ...]}

``kind`` is ``IID``, ``CLSID``, ``LIBID`` or ``GUID``.  For the first three
``name`` is a C identifier without the kind prefix (the symbol becomes
``IID_IWbemLocator``); for ``GUID`` it is the complete symbol
(``FOLDERID_Startup``, ``SID_STopLevelBrowser``).  A GUID may have several
names; the first one is its primary name.  ``propertykeys`` (optional) names
``PROPERTYKEY`` values (format ID and property ID); ``progids`` (optional)
maps ProgIDs to CLSIDs.  Files may be gzip-compressed.

The core reads no file a caller names: :func:`read_bundled_file` reads only
the files shipped in the package's ``data`` directory.  User database files
are read and written by the plugin's ``storage`` module, which hands the bytes
to :meth:`GUIDDatabase.from_bytes`.
"""

from __future__ import annotations

import functools
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from .errors import ParseError
from .guid import GUID, GUID_SIZE, MAX_SCAN_RESULTS, check_alignment
from .jsonio import decode_json, encode_json
from .reader import ByteReader

__all__ = [
    "BUNDLED_FILE",
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "GUIDDatabase",
    "GUIDInfo",
    "GuidMatch",
    "KINDS",
    "KIND_CLSID",
    "KIND_GUID",
    "KIND_IID",
    "KIND_LIBID",
    "MAX_DOCUMENT_BYTES",
    "MAX_ENTRIES",
    "MAX_NAME_LENGTH",
    "MAX_PROGID_LENGTH",
    "PROPERTY_KEY_SIZE",
    "SUPPLEMENT_FILE",
    "SYMBOL_PREFIXES",
    "bundled_path",
    "data_path",
    "is_valid_name",
    "is_valid_progid",
    "load_bundled",
    "merged_database",
    "parse_symbol",
    "read_bundled_file",
    "split_symbol",
    "supplement_path",
]

KIND_IID = "IID"
KIND_CLSID = "CLSID"
KIND_LIBID = "LIBID"
KIND_GUID = "GUID"
KINDS = (KIND_IID, KIND_CLSID, KIND_LIBID, KIND_GUID)
#: Symbol prefixes and the kind they denote (``DIID_`` is the SDK prefix of dispinterface IIDs).
SYMBOL_PREFIXES = (("DIID_", KIND_IID), ("IID_", KIND_IID), ("CLSID_", KIND_CLSID), ("LIBID_", KIND_LIBID))

FORMAT_NAME = "com-guid-database"
FORMAT_VERSION = 1
BUNDLED_FILE = "guids.json.gz"
SUPPLEMENT_FILE = "supplement.json"
MAX_DOCUMENT_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 250_000
MAX_NAME_LENGTH = 128
MAX_SOURCE_LENGTH = 512
MAX_SEARCH_RESULTS = 1000
MAX_PROGID_LENGTH = 128
MAX_PROPERTY_ID = 0xFFFFFFFF
#: A ``PROPERTYKEY``: the format ID GUID followed by the 32-bit property ID.
PROPERTY_KEY_SIZE = GUID_SIZE + 4
# JSON values (",", "[" and "{" bytes) a valid document can hold: 4 per entry, 4 per property key and 3 per
# ProgID, plus the top-level object, its lists and the commas a source text may contain (see from_bytes).
_JSON_VALUES_PER_ENTRY = 4 + 4 + 3
_JSON_VALUES_SLACK = 1024
_DOCUMENT_KEYS = frozenset({"format", "version", "source", "entries", "propertykeys", "progids"})
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PROGID_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")

GuidLike = Union[GUID, str]


def is_valid_name(name: object) -> bool:
    """True for an ASCII C identifier of at most :data:`MAX_NAME_LENGTH` characters."""
    return isinstance(name, str) and 0 < len(name) <= MAX_NAME_LENGTH and _NAME_RE.fullmatch(name) is not None


def is_valid_progid(progid: object) -> bool:
    """True for a ProgID such as ``WScript.Shell`` or ``Excel.Application.16`` (ASCII, at most 128 characters)."""
    return (isinstance(progid, str) and 0 < len(progid) <= MAX_PROGID_LENGTH
            and _PROGID_RE.fullmatch(progid) is not None)


@dataclass(frozen=True)
class GUIDInfo:
    """The name of a GUID and what it identifies (``IID``, ``CLSID``, ``LIBID`` or another ``GUID``)."""

    name: str
    kind: str

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}, not {self.kind!r}")
        if not is_valid_name(self.name):
            raise ValueError(f"name must be a C identifier of at most {MAX_NAME_LENGTH} characters, "
                             f"not {str(self.name)[:MAX_NAME_LENGTH + 8]!r}")

    @property
    def symbol(self) -> str:
        """``<kind>_<name>``, e.g. ``IID_IWbemLocator``; the name itself for kind ``GUID`` (``FOLDERID_Startup``)."""
        return self.name if self.kind == KIND_GUID else f"{self.kind}_{self.name}"

    def __str__(self) -> str:
        return self.symbol


def split_symbol(symbol: object) -> Optional[GUIDInfo]:
    """``IID_IUnknown`` -> ``GUIDInfo("IUnknown", "IID")``; ``None`` without a known prefix or a valid name."""
    if not isinstance(symbol, str):
        return None
    for prefix, kind in SYMBOL_PREFIXES:
        if symbol.startswith(prefix) and is_valid_name(symbol[len(prefix):]):
            return GUIDInfo(symbol[len(prefix):], kind)
    return None


def parse_symbol(symbol: object) -> Optional[GUIDInfo]:
    """Like :func:`split_symbol`, but any other C identifier becomes a ``GUID``-kind name (``SID_X``)."""
    split = split_symbol(symbol)
    if split is not None:
        return split
    if any(isinstance(symbol, str) and symbol.startswith(prefix) for prefix, _kind in SYMBOL_PREFIXES):
        return None  # "IID_" or "IID_1x": a broken symbol of a known kind, not another GUID
    return GUIDInfo(symbol, KIND_GUID) if is_valid_name(symbol) else None  # type: ignore[arg-type]


@dataclass(frozen=True)
class GuidMatch:
    """A known GUID found in a byte buffer.

    ``property_key`` is ``(pid, name)`` when the GUID is the format ID of a
    known ``PROPERTYKEY`` whose property ID follows it in memory; the match
    then covers :data:`PROPERTY_KEY_SIZE` bytes.
    """

    address: int
    guid: GUID
    info: GUIDInfo
    alternatives: Tuple[GUIDInfo, ...] = ()
    property_key: Optional[Tuple[int, str]] = None

    @property
    def names(self) -> Tuple[GUIDInfo, ...]:
        """Every name of the GUID, primary name first."""
        return self.alternatives or (self.info,)

    @property
    def size(self) -> int:
        return PROPERTY_KEY_SIZE if self.property_key is not None else GUID_SIZE


def _check_count(value: int, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{what} must be a non-negative integer, not {value!r}")
    return value


class GUIDDatabase:
    """Mapping GUID -> names (:class:`GUIDInfo`), primary name first; plus property keys and ProgIDs."""

    __slots__ = ("_entries", "_raw", "_keys", "_key_raw", "_progids", "source")

    def __init__(self, entries: Iterable[Tuple[GUID, GUIDInfo]] = (), *, source: str = "") -> None:
        self._entries: Dict[GUID, List[GUIDInfo]] = {}
        self._raw: Dict[bytes, GUIDInfo] = {}  # in-memory bytes -> primary name; the null GUID is never indexed
        self._keys: Dict[GUID, Dict[int, str]] = {}  # PROPERTYKEY format ID -> {property ID: name}
        self._key_raw: Dict[bytes, GUID] = {}
        self._progids: Dict[str, Tuple[str, GUID]] = {}  # lower-case ProgID -> (ProgID, CLSID)
        self.source = str(source)
        for guid, info in entries:
            self.add(guid, info)

    # -- building

    def add(self, guid: GUID, info: GUIDInfo, *, first: bool = False) -> bool:
        """Add a name for ``guid``; ``first`` makes it the primary name.  False if nothing changed."""
        if not isinstance(guid, GUID):
            raise TypeError(f"guid must be a GUID, not {type(guid).__name__}")
        if not isinstance(info, GUIDInfo):
            raise TypeError(f"info must be a GUIDInfo, not {type(info).__name__}")
        infos = self._entries.setdefault(guid, [])
        if info in infos:
            if not first or infos[0] == info:
                return False
            infos.remove(info)
        if first:
            infos.insert(0, info)
        else:
            infos.append(info)
        if not guid.is_null:
            self._raw[guid.to_bytes()] = infos[0]
        return True

    def add_property_key(self, fmtid: GUID, pid: int, name: str, *, replace: bool = False) -> bool:
        """Name the ``PROPERTYKEY`` ``(fmtid, pid)``; an existing name is kept unless ``replace``."""
        if not isinstance(fmtid, GUID):
            raise TypeError(f"fmtid must be a GUID, not {type(fmtid).__name__}")
        if not isinstance(pid, int) or isinstance(pid, bool) or not 0 <= pid <= MAX_PROPERTY_ID:
            raise ValueError(f"pid must be an integer from 0 to {MAX_PROPERTY_ID}, not {pid!r}")
        if not is_valid_name(name):
            raise ValueError(f"property key name must be a C identifier, not {str(name)[:MAX_NAME_LENGTH]!r}")
        if fmtid.is_null:
            raise ValueError("the null GUID is not a property key format ID")
        keys = self._keys.setdefault(fmtid, {})
        if keys.get(pid) == name or (pid in keys and not replace):
            return False
        keys[pid] = name
        self._key_raw[fmtid.to_bytes()] = fmtid
        return True

    def add_progid(self, progid: str, clsid: GUID, *, replace: bool = False) -> bool:
        """Map ``progid`` (case-insensitive) to ``clsid``; an existing mapping is kept unless ``replace``."""
        if not is_valid_progid(progid):
            raise ValueError(f"not a valid ProgID: {str(progid)[:MAX_PROGID_LENGTH]!r}")
        if not isinstance(clsid, GUID):
            raise TypeError(f"clsid must be a GUID, not {type(clsid).__name__}")
        key = progid.lower()
        if self._progids.get(key) == (progid, clsid) or (key in self._progids and not replace):
            return False
        self._progids[key] = (progid, clsid)
        return True

    def merge(self, other: "GUIDDatabase", *, prefer_other: bool = True) -> int:
        """Add every name of ``other``; with ``prefer_other`` its primary names win.  Returns the names added.

        Property keys and ProgIDs of ``other`` are added too; with ``prefer_other`` they replace ours.
        """
        if not isinstance(other, GUIDDatabase):
            raise TypeError(f"other must be a GUIDDatabase, not {type(other).__name__}")
        before = self.entry_count
        for guid, infos in other.items():
            existing = guid in self._entries
            ordered = reversed(infos) if prefer_other and existing else infos
            for info in ordered:
                self.add(guid, info, first=prefer_other and existing)
        for fmtid, pid, name in other.property_keys():
            self.add_property_key(fmtid, pid, name, replace=prefer_other)
        for progid, clsid in other.progids():
            self.add_progid(progid, clsid, replace=prefer_other)
        return self.entry_count - before

    def copy(self) -> "GUIDDatabase":
        clone = GUIDDatabase(source=self.source)
        clone._entries = {guid: list(infos) for guid, infos in self._entries.items()}
        clone._raw = dict(self._raw)
        clone._keys = {fmtid: dict(keys) for fmtid, keys in self._keys.items()}
        clone._key_raw = dict(self._key_raw)
        clone._progids = dict(self._progids)
        return clone

    def subset(self, guids: Iterable[GUID]) -> "GUIDDatabase":
        """A database with only the names of ``guids`` (to look a few GUIDs up in a view quickly)."""
        part = GUIDDatabase(source=self.source)
        for guid in guids:
            for info in self._entries.get(guid, ()):
                part.add(guid, info)
        return part

    # -- queries

    @staticmethod
    def _coerce(guid: GuidLike) -> GUID:
        if isinstance(guid, GUID):
            return guid
        if isinstance(guid, str):
            return GUID.from_string(guid)
        raise TypeError(f"a GUID or GUID string is expected, not {type(guid).__name__}")

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        return bool(self._entries)

    def __contains__(self, guid: object) -> bool:
        try:
            return self._coerce(guid) in self._entries  # type: ignore[arg-type]
        except (TypeError, ParseError):
            return False

    def __iter__(self) -> Iterator[GUID]:
        return iter(sorted(self._entries))

    @property
    def entry_count(self) -> int:
        """Number of (GUID, name) pairs."""
        return sum(len(infos) for infos in self._entries.values())

    @property
    def property_key_count(self) -> int:
        return sum(len(keys) for keys in self._keys.values())

    @property
    def progid_count(self) -> int:
        return len(self._progids)

    def items(self) -> Iterator[Tuple[GUID, Tuple[GUIDInfo, ...]]]:
        """``(GUID, names)`` in GUID order."""
        for guid in sorted(self._entries):
            yield guid, tuple(self._entries[guid])

    def kind_counts(self) -> Dict[str, int]:
        """Number of names per kind."""
        counts = {kind: 0 for kind in KINDS}
        for infos in self._entries.values():
            for info in infos:
                counts[info.kind] += 1
        return counts

    def lookup(self, guid: GuidLike) -> Optional[GUIDInfo]:
        """The primary name of ``guid`` (a :class:`GUID` or GUID text), or ``None``."""
        infos = self._entries.get(self._coerce(guid))
        return infos[0] if infos else None

    def lookup_all(self, guid: GuidLike) -> Tuple[GUIDInfo, ...]:
        return tuple(self._entries.get(self._coerce(guid), ()))

    def lookup_kind(self, guid: GuidLike, kind: str) -> Optional[GUIDInfo]:
        """The first name of ``guid`` with the given kind, or ``None``."""
        for info in self._entries.get(self._coerce(guid), ()):
            if info.kind == kind:
                return info
        return None

    def lookup_bytes(self, raw: bytes) -> Optional[GUIDInfo]:
        """Primary name for 16 bytes in memory order (``None`` for the null GUID and unknown GUIDs)."""
        if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) != GUID_SIZE:
            return None
        return self._raw.get(bytes(raw))

    def property_key(self, fmtid: GuidLike, pid: int) -> Optional[str]:
        """The name of the ``PROPERTYKEY`` ``(fmtid, pid)``, or ``None``."""
        return self._keys.get(self._coerce(fmtid), {}).get(pid)

    def property_keys(self) -> Iterator[Tuple[GUID, int, str]]:
        """``(fmtid, pid, name)`` in format-ID and property-ID order."""
        for fmtid in sorted(self._keys):
            keys = self._keys[fmtid]
            for pid in sorted(keys):
                yield fmtid, pid, keys[pid]

    def clsid_for_progid(self, progid: object) -> Optional[GUID]:
        """The CLSID of ``progid`` (case-insensitive, outer whitespace ignored), or ``None``."""
        if not isinstance(progid, str):
            return None
        found = self._progids.get(progid.strip().lower())
        return found[1] if found is not None else None

    def progids(self) -> Iterator[Tuple[str, GUID]]:
        """``(ProgID, CLSID)`` in ProgID order (case-insensitive)."""
        for key in sorted(self._progids):
            yield self._progids[key]

    def as_dict(self) -> Dict[str, GUIDInfo]:
        """``{"{XXXXXXXX-...}": primary name}`` in GUID order."""
        return {guid.to_string(): infos[0] for guid, infos in sorted(self._entries.items()) if infos}

    def find_name(self, name: str) -> List[Tuple[GUID, GUIDInfo]]:
        """GUIDs named exactly ``name`` (``IWbemLocator``, the symbol ``IID_IWbemLocator`` or ``SID_X``)."""
        if not isinstance(name, str):
            return []
        wanted = split_symbol(name)
        result = []
        for guid, infos in self.items():
            for info in infos:
                if info.name == name or info == wanted or info.symbol == name:
                    result.append((guid, info))
        return result

    def _search_hits(self, text: object) -> List[Tuple[GUID, GUIDInfo]]:
        if not isinstance(text, str) or not text.strip():
            return []
        try:
            guid = GUID.from_string(text)
        except ParseError:
            needle = text.strip().lower()
            hits = [(guid, info) for guid, infos in self._entries.items() for info in infos
                    if needle in info.symbol.lower()]
            hits.sort(key=lambda hit: (len(hit[1].symbol), hit[1].symbol, hit[0]))
            return hits
        return [(guid, info) for info in self.lookup_all(guid)]

    def search(self, text: str, *, limit: int = 100) -> List[Tuple[GUID, GUIDInfo]]:
        """GUID text: that GUID's names.  Other text: names whose symbol contains it (case-insensitive).

        Shorter symbols come first, so an exact name is listed before longer
        names that contain it.  :meth:`search_count` tells how many there are
        without ``limit``.
        """
        _check_count(limit, "limit")
        return self._search_hits(text)[:min(limit, MAX_SEARCH_RESULTS)]

    def search_count(self, text: str) -> int:
        """How many names :meth:`search` would find without a limit."""
        return len(self._search_hits(text))

    def search_property_keys(self, text: str, *, limit: int = 100) -> List[Tuple[GUID, int, str]]:
        """Property keys whose name contains ``text`` (or whose format ID ``text`` is), shortest name first."""
        _check_count(limit, "limit")
        if not isinstance(text, str) or not text.strip():
            return []
        try:
            fmtid = GUID.from_string(text)
        except ParseError:
            needle = text.strip().lower()
            hits = [key for key in self.property_keys() if needle in key[2].lower()]
            hits.sort(key=lambda key: (len(key[2]), key[2], key[0], key[1]))
        else:
            hits = [key for key in self.property_keys() if key[0] == fmtid]
        return hits[:min(limit, MAX_SEARCH_RESULTS)]

    def find_known(self, data: object, *, alignment: int = 4, base: int = 0,
                   max_results: int = MAX_SCAN_RESULTS) -> List[GuidMatch]:
        """Every occurrence of a known GUID in ``data`` at an ``alignment``-aligned address.

        ``data[0]`` is at address ``base``.  Matches are in address order and do
        not overlap; the null GUID is never reported.  A GUID that is the
        format ID of a known property key whose property ID follows it is
        reported with :attr:`GuidMatch.property_key` (also when the database
        has no name for the format ID itself).
        """
        reader = ByteReader(data)  # type: ignore[arg-type]
        check_alignment(alignment)
        _check_count(base, "base")
        _check_count(max_results, "max_results")
        index = self._raw
        keys = self._key_raw
        if not (index or keys) or not max_results:
            return []
        buf = reader.data
        matches: List[GuidMatch] = []
        next_free = 0
        for off in reader.aligned_offsets(GUID_SIZE, alignment, base):
            if off < next_free:
                continue
            raw = buf[off:off + GUID_SIZE]
            info = index.get(raw)
            key = None
            if raw in keys and reader.contains(off + GUID_SIZE, 4):
                pid = reader.u32(off + GUID_SIZE)
                name = self._keys[keys[raw]].get(pid)
                key = (pid, name) if name is not None else None
            if info is None and key is None:
                continue
            guid = GUID.from_bytes(raw)
            if info is None:  # known only as the format ID of this property key
                match = GuidMatch(base + off, guid, GUIDInfo(key[1], KIND_GUID), (), key)  # type: ignore[index]
            else:
                match = GuidMatch(base + off, guid, info, tuple(self._entries[guid]), key)
            matches.append(match)
            if len(matches) >= max_results:
                break
            next_free = off + match.size
        return matches

    # -- serialisation

    def to_document(self) -> dict:
        entries = [[guid.to_string(braces=False), info.kind, info.name] for guid, infos in self.items()
                   for info in infos]
        document = {"format": FORMAT_NAME, "version": FORMAT_VERSION, "source": self.source, "entries": entries}
        if self._keys:
            document["propertykeys"] = [[fmtid.to_string(braces=False), pid, name]
                                        for fmtid, pid, name in self.property_keys()]
        if self._progids:
            document["progids"] = [[progid, clsid.to_string(braces=False)] for progid, clsid in self.progids()]
        return document

    def to_bytes(self, *, compress: bool = True) -> bytes:
        """The file image of the database (the plugin's ``storage`` module writes it to disk)."""
        return encode_json(self.to_document(), compress=compress)

    @classmethod
    def from_document(cls, document: object, *, max_entries: int = MAX_ENTRIES) -> "GUIDDatabase":
        """Validate a decoded JSON document; :class:`ParseError` names the first problem."""
        _check_count(max_entries, "max_entries")
        if not isinstance(document, dict):
            raise ParseError("a GUID database must be a JSON object")
        unknown = sorted(set(document) - _DOCUMENT_KEYS)
        if unknown:
            raise ParseError(f"unknown keys in GUID database: {', '.join(repr(k[:32]) for k in unknown[:5])}")
        if document.get("format") != FORMAT_NAME:
            raise ParseError(f"not a GUID database (format must be {FORMAT_NAME!r})")
        version = document.get("version")
        if type(version) is not int or version != FORMAT_VERSION:
            raise ParseError(f"unsupported GUID database version {version!r} (expected {FORMAT_VERSION})")
        source = document.get("source", "")
        if not isinstance(source, str) or len(source) > MAX_SOURCE_LENGTH:
            raise ParseError(f"source must be a string of at most {MAX_SOURCE_LENGTH} characters")
        entries = document.get("entries")
        if not isinstance(entries, list):
            raise ParseError("entries must be a list")
        if len(entries) > max_entries:
            raise ParseError(f"{len(entries)} entries exceed the limit of {max_entries}")
        db = cls(source=source)
        for number, entry in enumerate(entries):
            if not (isinstance(entry, list) and len(entry) == 3 and all(isinstance(item, str) for item in entry)):
                raise ParseError(f"entry {number} must be a list of three strings [guid, kind, name]")
            try:
                guid = GUID.from_string(entry[0])
                info = GUIDInfo(entry[2], entry[1])
            except ValueError as exc:  # ParseError is a ValueError too
                raise ParseError(f"entry {number}: {exc}") from None
            db.add(guid, info)
        db._read_property_keys(document.get("propertykeys", []), max_entries)
        db._read_progids(document.get("progids", []), max_entries)
        return db

    def _read_property_keys(self, keys: object, max_entries: int) -> None:
        if not isinstance(keys, list):
            raise ParseError("propertykeys must be a list")
        if len(keys) > max_entries:
            raise ParseError(f"{len(keys)} property keys exceed the limit of {max_entries}")
        for number, entry in enumerate(keys):
            if not (isinstance(entry, list) and len(entry) == 3 and isinstance(entry[0], str)
                    and type(entry[1]) is int and isinstance(entry[2], str)):
                raise ParseError(f"property key {number} must be [format id, property id, name]")
            try:
                fmtid = GUID.from_string(entry[0])
                known = self._keys.get(fmtid, {}).get(entry[1])
                self.add_property_key(fmtid, entry[1], entry[2])
            except ValueError as exc:
                raise ParseError(f"property key {number}: {exc}") from None
            if known is not None and known != entry[2]:  # a later name would be dropped without a word
                raise ParseError(f"property key {number}: ({fmtid}, {entry[1]}) is already named {known!r}")

    def _read_progids(self, progids: object, max_entries: int) -> None:
        if not isinstance(progids, list):
            raise ParseError("progids must be a list")
        if len(progids) > max_entries:
            raise ParseError(f"{len(progids)} ProgIDs exceed the limit of {max_entries}")
        for number, entry in enumerate(progids):
            if not (isinstance(entry, list) and len(entry) == 2 and all(isinstance(item, str) for item in entry)):
                raise ParseError(f"ProgID {number} must be [progid, clsid]")
            try:
                clsid = GUID.from_string(entry[1])
                known = self._progids.get(entry[0].lower())
                self.add_progid(entry[0], clsid)
            except ValueError as exc:
                raise ParseError(f"ProgID {number}: {exc}") from None
            if known is not None and known[1] != clsid:  # a later CLSID would be dropped without a word
                raise ParseError(f"ProgID {number}: {entry[0][:MAX_PROGID_LENGTH]!r} is already mapped to {known[1]}")

    @classmethod
    def from_bytes(cls, blob: object, *, max_bytes: int = MAX_DOCUMENT_BYTES,
                   max_entries: int = MAX_ENTRIES) -> "GUIDDatabase":
        """Decode a (possibly gzip-compressed) database file image.

        Before decoding, the number of JSON values is capped by what a valid
        document with at most ``max_entries`` entries, property keys and
        ProgIDs can hold, so a small file cannot make the decoder build
        millions of objects: an entry or a property key adds four ``,``/``[``
        bytes (its ``[``, two inner commas, one separator), a ProgID three, and
        the top-level object with its lists and a source text of at most
        :data:`MAX_SOURCE_LENGTH` characters fewer than 1024.
        """
        _check_count(max_entries, "max_entries")
        max_values = _JSON_VALUES_PER_ENTRY * max_entries + _JSON_VALUES_SLACK
        return cls.from_document(decode_json(blob, max_bytes=max_bytes, what="GUID database", max_values=max_values),
                                 max_entries=max_entries)


def data_path(name: str) -> str:
    """Absolute path of a file in the package's ``data`` directory."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", name)


def read_bundled_file(name: str, limit: int) -> bytes:
    """The contents of ``data/<name>``, a read-only file shipped with the plugin.

    This is the core's only file access: it reads the package's own data files
    (``guids.json.gz``, ``supplement.json``, ``interfaces.json.gz``,
    ``apis.json.gz``), never a path that a caller or a user supplies, and it
    writes nothing.  :class:`ParseError` when the file is larger than
    ``limit`` bytes; ``OSError`` (a damaged installation) is passed through.
    """
    if not (isinstance(name, str) and name and name not in (".", "..") and "/" not in name and "\\" not in name
            and os.path.basename(name) == name):
        raise ValueError(f"not the name of a bundled data file: {name!r}")
    with open(data_path(name), "rb") as handle:
        blob = handle.read(limit + 1)
    if len(blob) > limit:
        raise ParseError(f"the bundled {name} is larger than {limit} bytes")
    return blob


def bundled_path() -> str:
    """Absolute path of the bundled ``data/guids.json.gz``."""
    return data_path(BUNDLED_FILE)


def supplement_path() -> str:
    """Absolute path of ``data/supplement.json``: curated GUIDs and ProgIDs that win32metadata lacks."""
    return data_path(SUPPLEMENT_FILE)


@functools.lru_cache(maxsize=1)
def _bundled() -> GUIDDatabase:
    """The bundled database plus the curated supplement, whose names win (parsed once; never handed out)."""
    db = GUIDDatabase.from_bytes(read_bundled_file(BUNDLED_FILE, MAX_DOCUMENT_BYTES))
    supplement = GUIDDatabase.from_bytes(read_bundled_file(SUPPLEMENT_FILE, MAX_DOCUMENT_BYTES))
    db.merge(supplement, prefer_other=True)
    db.source = f"{db.source}; {supplement.source}"
    return db


def load_bundled() -> GUIDDatabase:
    """A new, independent copy of the bundled database (the files are parsed once per process)."""
    return _bundled().copy()


def merged_database(base: GUIDDatabase, extras: Sequence[GUIDDatabase]) -> GUIDDatabase:
    """``base`` plus every database of ``extras``; later databases win primary names."""
    result = base.copy()
    for extra in extras:
        result.merge(extra, prefer_other=True)
    return result
