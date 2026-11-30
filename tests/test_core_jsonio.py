"""Capped gzip/JSON decoding, deterministic encoding and atomic file writes."""

import gzip
import json
import os
import zlib

import pytest

from com_guid.core import jsonio
from com_guid.core.errors import ParseError
from com_guid.core.jsonio import (MAX_GZIP_MEMBERS, MAX_INT_DIGITS, decode_json, decompress_capped, encode_json,
                                  read_file_capped, write_file_atomic)

DOC = {"format": "x", "entries": [["a", "b", "c"]], "n": 3}


# --------------------------------------------------------------------------- gzip


def test_decompress_single_and_multiple_members():
    assert decompress_capped(gzip.compress(b"hello"), 100) == b"hello"
    assert decompress_capped(gzip.compress(b"ab") + gzip.compress(b"cd"), 100) == b"abcd"
    assert decompress_capped(gzip.compress(b"ab") + b"\x00" * 8, 100) == b"ab"  # zero padding as gzip(1) accepts
    assert decompress_capped(b"", 10) == b""


def test_decompress_limit_is_exact():
    payload = b"x" * 1000
    assert decompress_capped(gzip.compress(payload), 1000) == payload
    with pytest.raises(ParseError, match="larger than 999"):
        decompress_capped(gzip.compress(payload), 999)
    with pytest.raises(ParseError):
        decompress_capped(gzip.compress(b"ab") + gzip.compress(b"cd"), 3)


def test_decompression_bomb_is_stopped_early():
    bomb = gzip.compress(b"\x00" * (64 * 1024 * 1024))
    assert len(bomb) < 100_000
    with pytest.raises(ParseError, match="larger than"):
        decompress_capped(bomb, 1024 * 1024)


@pytest.mark.parametrize("blob, message", [
    (b"not gzip", "not a gzip stream"),
    (gzip.compress(b"abc") + b"junk", "trailing data"),
    (gzip.compress(b"abcdef")[:-6], "truncated"),
    (gzip.compress(b"abcdef")[:12], "truncated"),
    (gzip.compress(b"abc")[:-8] + b"\x00\x00\x00\x00" + gzip.compress(b"abc")[-4:], "corrupt"),
    (b"\x1f\x8b\x08\x00" + b"\xff" * 30, "corrupt"),
])
def test_corrupt_gzip(blob, message):
    with pytest.raises(ParseError, match=message):
        decompress_capped(blob, 1000)


def test_member_count_is_capped():
    blob = gzip.compress(b"a") * (MAX_GZIP_MEMBERS + 1)
    with pytest.raises(ParseError, match="members"):
        decompress_capped(blob, 10_000)
    assert decompress_capped(gzip.compress(b"a") * MAX_GZIP_MEMBERS, 10_000) == b"a" * MAX_GZIP_MEMBERS


def test_negative_limit_is_a_programming_error():
    with pytest.raises(ValueError):
        decompress_capped(b"", -1)


# --------------------------------------------------------------------------- JSON


def test_decode_plain_gzip_and_bom():
    text = json.dumps(DOC).encode()
    assert decode_json(text, max_bytes=1000) == DOC
    assert decode_json(gzip.compress(text), max_bytes=1000) == DOC
    assert decode_json(b"\xef\xbb\xbf" + text, max_bytes=1000) == DOC
    assert decode_json(bytearray(text), max_bytes=1000) == DOC
    assert decode_json(memoryview(text), max_bytes=1000) == DOC


@pytest.mark.parametrize("blob, message", [
    (b'{"a": 1.5}', "floating-point"),
    (b'{"a": 1e5}', "floating-point"),
    (b'{"a": NaN}', "constant"),
    (b'{"a": Infinity}', "constant"),
    (b'{"a": -Infinity}', "constant"),
    (b'{"a": 1' + b"0" * MAX_INT_DIGITS + b"}", "digits"),
    (b'{"a": 1, "a": 2}', "duplicate key"),
    (b"\xff\xfe{}", "not UTF-8"),
    (b'{"a": "\xc3\x28"}', "not UTF-8"),
    (b"{", "not valid JSON"),
    (b"", "not valid JSON"),
    (b"[1, 2,]", "not valid JSON"),
    (b'{"a": 1} trailing', "not valid JSON"),
])
def test_decode_rejects(blob, message):
    with pytest.raises(ParseError, match=message):
        decode_json(blob, max_bytes=10_000_000, what="doc")


def test_deep_nesting_is_a_parse_error_not_a_recursion_error():
    # Kept out of the parametrised test: pytest puts test ids into an environment variable, which
    # Windows limits to 32767 characters.
    with pytest.raises(ParseError, match="nested too deeply"):
        decode_json(b"[" * 100_000 + b"]" * 100_000, max_bytes=10_000_000, what="doc")
    with pytest.raises(ParseError, match="nested too deeply"):
        decode_json(b'{"a":' * 100_000 + b"1" + b"}" * 100_000, max_bytes=10_000_000, what="doc")


def test_decode_size_caps_apply_before_and_after_inflation():
    text = json.dumps({"k": "v" * 500}).encode()
    with pytest.raises(ParseError, match="larger than"):
        decode_json(text, max_bytes=100)
    with pytest.raises(ParseError, match="larger than"):
        decode_json(gzip.compress(text), max_bytes=100)


@pytest.mark.parametrize("value", [None, "text", 5, ["a"]])
def test_decode_rejects_non_bytes(value):
    with pytest.raises(ParseError):
        decode_json(value, max_bytes=100)


def test_integers_up_to_the_digit_limit_are_fine():
    assert decode_json(b'{"a": ' + b"9" * MAX_INT_DIGITS + b"}", max_bytes=1000) == {"a": int("9" * MAX_INT_DIGITS)}


def test_encode_is_deterministic_compact_and_ascii():
    plain = encode_json({"b": 1, "a": ["\u00e9"]}, compress=False)
    assert plain == b'{"b":1,"a":["\\u00e9"]}\n'
    packed = encode_json(DOC, compress=True)
    assert packed == encode_json(DOC, compress=True)
    assert packed[4:8] == b"\x00\x00\x00\x00"  # gzip mtime 0
    assert decode_json(packed, max_bytes=1000) == DOC
    with pytest.raises(ValueError):
        encode_json({"a": float("nan")}, compress=False)


# --------------------------------------------------------------------------- files


def test_read_file_capped(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"x" * 10)
    assert read_file_capped(path, 10) == b"x" * 10
    with pytest.raises(ParseError, match="larger than 9"):
        read_file_capped(path, 9)
    with pytest.raises(OSError):
        read_file_capped(tmp_path / "missing.bin", 10)


def test_write_file_atomic_creates_and_replaces(tmp_path):
    path = tmp_path / "out.json"
    write_file_atomic(path, b"one")
    write_file_atomic(str(path), b"two")
    assert path.read_bytes() == b"two"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.json"]


def test_write_file_atomic_cleans_up_on_failure(tmp_path, monkeypatch):
    path = tmp_path / "out.json"
    path.write_bytes(b"old")

    def broken_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(jsonio.os, "replace", broken_replace)
    with pytest.raises(OSError, match="disk full"):
        write_file_atomic(path, b"new")
    assert path.read_bytes() == b"old"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.json"]


def test_write_file_atomic_ignores_cleanup_errors(tmp_path, monkeypatch):
    def broken_replace(src, dst):
        raise OSError("disk full")

    def broken_unlink(path):
        raise OSError("busy")

    monkeypatch.setattr(jsonio.os, "replace", broken_replace)
    monkeypatch.setattr(jsonio.os, "unlink", broken_unlink)
    with pytest.raises(OSError, match="disk full"):
        write_file_atomic(tmp_path / "x.json", b"data")


def test_zlib_streams_are_not_mistaken_for_gzip():
    # A zlib (not gzip) stream does not start with the gzip magic and is therefore parsed as JSON text.
    with pytest.raises(ParseError):
        decode_json(zlib.compress(b"{}"), max_bytes=100)
    assert os.path.basename(jsonio.__file__) == "jsonio.py"
