"""Reading and writing GUID database files that the user names, kept out of the pure core.

The core only reads the plugin's own bundled data files; every other file
access of the plugin is here.  Reading is size-capped (the bytes are then
decoded by :meth:`.core.database.GUIDDatabase.from_bytes` with its own
limits).

Nothing is ever deleted.  A file is written to a uniquely named
``.tmp-*.part`` file next to its target, flushed to disk and then renamed over
the target, so the target is either the old or the new file.  When writing or
renaming fails, the exception propagates and only the ``.part`` file may be
left behind.
"""

from __future__ import annotations

import os
import tempfile
from typing import Optional

from .core.database import MAX_DOCUMENT_BYTES, MAX_ENTRIES, GUIDDatabase
from .core.errors import ParseError

__all__ = ["load_database", "read_file_capped", "save_database", "write_file_atomic"]


def read_file_capped(path: "os.PathLike[str] | str", limit: int) -> bytes:
    """The contents of ``path``; :class:`ParseError` if it is larger than ``limit`` bytes.

    ``OSError`` (missing file, no permission) is passed through unchanged.
    """
    with open(path, "rb") as handle:
        blob = handle.read(limit + 1)
    if len(blob) > limit:
        raise ParseError(f"{os.fspath(path)} is larger than {limit} bytes")
    return blob


def load_database(path: "os.PathLike[str] | str", *, max_bytes: int = MAX_DOCUMENT_BYTES,
                  max_entries: int = MAX_ENTRIES) -> GUIDDatabase:
    """Read a database file (``OSError`` for I/O problems, :class:`ParseError` for bad content)."""
    return GUIDDatabase.from_bytes(read_file_capped(path, max_bytes), max_bytes=max_bytes, max_entries=max_entries)


def write_file_atomic(path: "os.PathLike[str] | str", data: bytes) -> None:
    """Write ``data`` to a temporary ``.tmp-*.part`` file next to ``path`` and rename it into place."""
    target = os.fspath(path)
    directory = os.path.dirname(os.path.abspath(target))
    handle, temporary = tempfile.mkstemp(prefix=".tmp-", suffix=".part", dir=directory)
    with os.fdopen(handle, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, target)


def save_database(database: GUIDDatabase, path: "os.PathLike[str] | str", *,
                  compress: Optional[bool] = None) -> None:
    """Write ``database``; compressed when ``compress`` is true or, by default, for ``.gz`` paths."""
    if compress is None:
        compress = os.fspath(path).lower().endswith(".gz")
    write_file_atomic(path, database.to_bytes(compress=compress))
