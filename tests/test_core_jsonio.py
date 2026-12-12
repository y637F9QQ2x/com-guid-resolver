"""Capped gzip/JSON decoding and deterministic encoding (file reads and writes live in the plugin's storage
module)."""

import gzip
import json
import os
import zlib

import pytest

from com_guid.core import jsonio
from com_guid.core.errors import ParseError
from com_guid.core.jsonio import MAX_GZIP_MEMBERS, MAX_INT_DIGITS, decode_json, decompress_capped, encode_json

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


def test_the_core_does_not_write_files():
    assert not hasattr(jsonio, "write_file_atomic") and "write_file_atomic" not in jsonio.__all__
    assert not hasattr(jsonio, "read_file_capped")  # reading user files is the storage module's job too


# --------------------------------------------------------------------------- the JSON value cap


def test_value_cap_rejects_a_small_file_with_millions_of_values_before_decoding(monkeypatch):
    count = 200_000
    blob = gzip.compress(b"[" + b"{}," * count + b"{}]", mtime=0)
    assert len(blob) < 5_000  # a tiny file ...

    def never(*args, **kwargs):
        raise AssertionError("json.loads must not run")

    monkeypatch.setattr(jsonio.json, "loads", never)
    with pytest.raises(ParseError, match="holds more JSON values than its size limits allow"):
        decode_json(blob, max_bytes=10_000_000, what="doc", max_values=count)  # ... with 2 * count + 2 values


def test_value_cap_counts_commas_and_brackets():
    text = b'{"a": [1, 2, {"b": "c"}]}'  # 2 '{', 1 '[' and 2 ','
    assert text.count(b"{") + text.count(b"[") + text.count(b",") == 5
    assert decode_json(text, max_bytes=100, max_values=5) == {"a": [1, 2, {"b": "c"}]}
    assert decode_json(gzip.compress(text), max_bytes=100, max_values=5) == {"a": [1, 2, {"b": "c"}]}
    with pytest.raises(ParseError, match="more JSON values"):
        decode_json(text, max_bytes=100, max_values=4)
    with pytest.raises(ParseError, match="more JSON values"):
        decode_json(gzip.compress(text), max_bytes=100, max_values=4)  # counted after inflation
    assert decode_json(b"[[[[]]]]", max_bytes=100, max_values=None) == [[[[]]]]


def test_zlib_streams_are_not_mistaken_for_gzip():
    # A zlib (not gzip) stream does not start with the gzip magic and is therefore parsed as JSON text.
    with pytest.raises(ParseError):
        decode_json(zlib.compress(b"{}"), max_bytes=100)
    assert os.path.basename(jsonio.__file__) == "jsonio.py"
