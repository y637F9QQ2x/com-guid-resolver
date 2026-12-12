"""Export the COM registrations of this Windows machine as a com-guid-database file (development tool).

Usage::

    python tools/registry_db.py OUTPUT.json[.gz] [--source TEXT] [--limit N]

Reads ``HKEY_CLASSES_ROOT`` (only reads; nothing is written to the registry):

* ``CLSID\\{clsid}``: kind ``CLSID``, named after the class's ProgID
  (``WScript.Shell.1`` -> ``WScript_Shell_1``) or else its default value;
  its ``ProgID`` and ``VersionIndependentProgID`` become ProgID entries;
* ``Interface\\{iid}``: kind ``IID``, named after the default value
  (``IShellWindows``; a description such as ``IAzScope interface`` gives
  ``IAzScope``);
* ``TypeLib\\{libid}\\<version>``: kind ``LIBID``, named after the default
  value of the newest version;
* ``<ProgID>\\CLSID``: ProgID entries for every top-level ProgID.

Names are turned into C identifiers.  Add the output file to the plugin's
``databasePaths`` setting to use it.
"""

from __future__ import annotations

import argparse
import importlib
import re
import sys
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Protocol, Sequence, Tuple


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
_database = importlib.import_module(f"{_PKG}.core.database")
_guid = importlib.import_module(f"{_PKG}.core.guid")
_errors = importlib.import_module(f"{_PKG}.core.errors")
_storage = importlib.import_module(f"{_PKG}.storage")

MAX_KEYS = 500_000
_NOT_IDENTIFIER = re.compile(r"[^A-Za-z0-9_]+")
_VERSION = re.compile(r"([0-9A-Fa-f]{1,8})(?:\.([0-9A-Fa-f]{1,8}))?")


class Reader(Protocol):
    """What the export needs from a registry: the subkey names and the default value of a key path."""

    def subkeys(self, path: str) -> List[str]: ...

    def default(self, path: str) -> Optional[str]: ...


class WinregReader:
    """:class:`Reader` over ``HKEY_CLASSES_ROOT`` of this machine (Windows only)."""

    def __init__(self) -> None:
        import winreg  # Windows only; imported here so the module loads elsewhere (for the tests)

        self._winreg = winreg

    def _open(self, path: str):
        return self._winreg.OpenKey(self._winreg.HKEY_CLASSES_ROOT, path)

    def subkeys(self, path: str) -> List[str]:
        names: List[str] = []
        try:
            with self._open(path) as key:
                for index in range(MAX_KEYS):
                    try:
                        names.append(self._winreg.EnumKey(key, index))
                    except OSError:  # no more subkeys
                        break
        except OSError:
            return []
        return names

    def default(self, path: str) -> Optional[str]:
        try:
            with self._open(path) as key:
                value, kind = self._winreg.QueryValueEx(key, "")
        except OSError:
            return None
        return value if isinstance(value, str) and kind in (self._winreg.REG_SZ, self._winreg.REG_EXPAND_SZ) else None


def identifier(text: Optional[str]) -> Optional[str]:
    """``text`` as a C identifier for a database name, or ``None`` when nothing usable is left."""
    if not text:
        return None
    name = _NOT_IDENTIFIER.sub("_", text.strip()).strip("_")
    name = re.sub(r"__+", "_", name)
    if not name:
        return None
    if name[0].isdigit():
        name = "_" + name
    name = name[:_database.MAX_NAME_LENGTH]
    return name if _database.is_valid_name(name) else None


def interface_name(text: Optional[str]) -> Optional[str]:
    """``IShellWindows`` stays; ``IAzScope interface`` becomes ``IAzScope``; other descriptions are converted."""
    if text:
        first = text.strip().split(" ", 1)[0]
        if re.fullmatch(r"I[A-Z][A-Za-z0-9_]*", first) and _database.is_valid_name(first):
            return first
    return identifier(text)


def _guid_of(name: str):
    try:
        return _guid.GUID.from_string(name)
    except _errors.ParseError:
        return None


def _newest(versions: Iterable[str]) -> Optional[str]:
    def key(text: str) -> Tuple[int, int]:
        match = _VERSION.fullmatch(text)
        if match is None:
            return (-1, -1)
        return int(match.group(1), 16), int(match.group(2) or "0", 16)

    candidates = [v for v in versions if _VERSION.fullmatch(v)]
    return max(candidates, key=key) if candidates else None


def _add_progid(db, progid: Optional[str], clsid) -> None:
    if progid and _database.is_valid_progid(progid.strip()):
        db.add_progid(progid.strip(), clsid)


def export(reader: Reader, *, source: str = "HKEY_CLASSES_ROOT", limit: Optional[int] = None,
           progress: Optional[Callable[[str], None]] = None):
    """Build the database from ``reader`` (``limit`` caps the keys read per section, for quick tests)."""
    db = _database.GUIDDatabase(source=source[:512])

    def keys(path: str) -> List[str]:
        found = reader.subkeys(path)
        return found[:limit] if limit is not None else found

    # Interfaces first: a GUID registered both as an interface and as its proxy/stub class keeps the interface
    # name as its primary name, as in the bundled database (IID, CLSID, LIBID).
    for name in keys("Interface"):
        iid = _guid_of(name)
        label = interface_name(reader.default(f"Interface\\{name}")) if iid is not None and not iid.is_null else None
        if label is not None:
            db.add(iid, _database.GUIDInfo(label, _database.KIND_IID))
    for name in keys("CLSID"):
        clsid = _guid_of(name)
        if clsid is None or clsid.is_null:
            continue
        progid = reader.default(f"CLSID\\{name}\\ProgID")
        independent = reader.default(f"CLSID\\{name}\\VersionIndependentProgID")
        label = identifier(independent) or identifier(progid) or identifier(reader.default(f"CLSID\\{name}"))
        if label is not None:
            db.add(clsid, _database.GUIDInfo(label, _database.KIND_CLSID))
        _add_progid(db, progid, clsid)
        _add_progid(db, independent, clsid)
    if progress is not None:
        progress(f"interfaces and classes: {len(db)}")
    for name in keys("TypeLib"):
        libid = _guid_of(name)
        if libid is None or libid.is_null:
            continue
        version = _newest(reader.subkeys(f"TypeLib\\{name}"))
        label = identifier(reader.default(f"TypeLib\\{name}\\{version}")) if version is not None else None
        if label is not None:
            db.add(libid, _database.GUIDInfo(label, _database.KIND_LIBID))
    for name in keys(""):
        if name.startswith((".", "{")) or not _database.is_valid_progid(name):
            continue
        clsid = _guid_of(reader.default(f"{name}\\CLSID") or "")
        if clsid is not None and not clsid.is_null:
            _add_progid(db, name, clsid)
    if progress is not None:
        progress(f"total: {len(db)} GUIDs, {db.entry_count} names, {db.progid_count} ProgIDs")
    return db


def main(argv: Optional[Sequence[str]] = None, *, reader: Optional[Reader] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("output", type=Path)
    parser.add_argument("--source", default=None, help="text stored in the database's source field")
    parser.add_argument("--limit", type=int, default=None, help="read at most this many keys per section")
    args = parser.parse_args(argv)
    if reader is None:
        if sys.platform != "win32":
            raise SystemExit("registry_db.py reads the Windows registry and runs on Windows only")
        reader = WinregReader()
    source = args.source or "HKEY_CLASSES_ROOT of the machine that ran tools/registry_db.py"
    db = export(reader, source=source, limit=args.limit, progress=print)
    _storage.save_database(db, args.output)
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
