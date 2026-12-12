"""storage.py: capped reads and atomic writes of GUID database files, which never delete anything."""

import os
from pathlib import Path

import pytest

from com_guid import storage
from com_guid.core.database import GUIDDatabase, GUIDInfo
from com_guid.core.errors import ParseError
from com_guid.core.guid import GUID

IUNKNOWN = GUID.from_string("{00000000-0000-0000-C000-000000000046}")
LOCATOR_CLSID = GUID.from_string("{4590F811-1D3A-11D0-891F-00AA004B2E24}")
LOCATOR_IID = GUID.from_string("{DC12A687-737F-11CF-884D-00AA004B2E24}")


def small_db():
    db = GUIDDatabase(source="unit test")
    db.add(IUNKNOWN, GUIDInfo("IUnknown", "IID"))
    db.add(LOCATOR_CLSID, GUIDInfo("WbemLocator", "CLSID"))
    db.add(LOCATOR_IID, GUIDInfo("IWbemLocator", "IID"))
    db.add(LOCATOR_IID, GUIDInfo("LocatorLib", "LIBID"))
    return db


def test_read_file_capped(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"x" * 10)
    assert storage.read_file_capped(path, 10) == b"x" * 10
    with pytest.raises(ParseError, match="larger than 9"):
        storage.read_file_capped(path, 9)
    with pytest.raises(OSError):
        storage.read_file_capped(tmp_path / "missing.bin", 10)


def test_load_database_errors(tmp_path):
    with pytest.raises(OSError):
        storage.load_database(tmp_path / "missing.json")
    big = tmp_path / "big.json"
    storage.save_database(small_db(), big)
    with pytest.raises(ParseError):
        storage.load_database(big, max_bytes=10)
    with pytest.raises(ParseError, match="exceed"):
        storage.load_database(big, max_entries=2)
    broken = tmp_path / "broken.json.gz"
    broken.write_bytes(b"\x1f\x8b garbage")
    with pytest.raises(ParseError):
        storage.load_database(broken)


def test_save_round_trip_and_compression_by_suffix(tmp_path):
    db = small_db()
    for name in ("db.json.gz", "db.json", "DB.JSON.GZ"):
        path = tmp_path / name
        storage.save_database(db, path)
        assert (path.read_bytes()[:2] == b"\x1f\x8b") is name.lower().endswith(".gz")
        assert list(storage.load_database(path).items()) == list(db.items())
    storage.save_database(db, tmp_path / "forced.json", compress=True)
    assert (tmp_path / "forced.json").read_bytes()[:2] == b"\x1f\x8b"
    storage.save_database(db, str(tmp_path / "plain.json.gz"), compress=False)
    assert (tmp_path / "plain.json.gz").read_bytes() == db.to_bytes(compress=False)


def test_write_file_atomic_creates_and_replaces(tmp_path):
    path = tmp_path / "out.json"
    storage.write_file_atomic(path, b"one")
    storage.write_file_atomic(str(path), b"two")
    assert path.read_bytes() == b"two"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.json"]  # nothing left behind


def _no_deletions(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("the plugin must not delete files")

    for name in ("unlink", "remove", "rmdir"):
        monkeypatch.setattr(storage.os, name, forbidden)


def test_a_failed_rename_leaves_the_target_and_deletes_nothing(tmp_path, monkeypatch):
    path = tmp_path / "out.json"
    path.write_bytes(b"old")

    def broken_replace(src, dst):
        raise OSError("disk full")

    _no_deletions(monkeypatch)
    monkeypatch.setattr(storage.os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        storage.write_file_atomic(path, b"new")
    assert path.read_bytes() == b"old"
    left = sorted(p.name for p in tmp_path.iterdir() if p.name != "out.json")
    assert len(left) == 1 and left[0].startswith(".tmp-") and left[0].endswith(".part")  # only the unfinished copy
    assert (tmp_path / left[0]).read_bytes() == b"new"


def test_a_failed_write_propagates_and_deletes_nothing(tmp_path, monkeypatch):
    path = tmp_path / "out.json"
    path.write_bytes(b"old")

    def broken_fsync(descriptor):
        raise OSError("i/o error")

    _no_deletions(monkeypatch)
    monkeypatch.setattr(storage.os, "fsync", broken_fsync)
    with pytest.raises(OSError, match="i/o error"):
        storage.save_database(small_db(), path)
    assert path.read_bytes() == b"old"
    with pytest.raises(OSError):
        storage.write_file_atomic(tmp_path / "missing directory" / "x.json", b"data")
    assert not (tmp_path / "missing directory").exists()


def test_the_storage_module_never_deletes():
    text = Path(storage.__file__).read_text(encoding="utf-8")
    for call in ("os.unlink", "os.remove", "os.rmdir", "os.removedirs", "shutil.rmtree"):
        assert call not in text
    assert os.path.basename(storage.__file__) == "storage.py"
