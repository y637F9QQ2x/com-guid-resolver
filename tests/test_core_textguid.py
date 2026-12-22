"""GUID text in strings and C string decoding."""

import random

import pytest

from com_guid.core.guid import GUID
from com_guid.core.textguid import MAX_GUIDS_PER_TEXT, decode_c_string, guids_in_text, is_plausible_text

CMSTPLUA = GUID.from_string("{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")


@pytest.mark.parametrize("text, expected", [
    ("Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}", [(28, CMSTPLUA)]),
    ("Software\\Classes\\CLSID\\{3e5fc7f9-9a51-4367-9063-a120244fbec7}\\InprocServer32", [(23, CMSTPLUA)]),
    ("3E5FC7F9-9A51-4367-9063-A120244FBEC7", [(0, CMSTPLUA)]),
    ("clsid:3E5FC7F9-9A51-4367-9063-A120244FBEC7}", [(6, CMSTPLUA)]),  # one brace only: not part of it
    ("{3E5FC7F9-9A51-4367-9063-A120244FBEC7", [(1, CMSTPLUA)]),
    ("A3E5FC7F9-9A51-4367-9063-A120244FBEC7", []),  # glued to more hex digits
    ("3E5FC7F9-9A51-4367-9063-A120244FBEC7-0", []),
    ("3E5FC7F9-9A51-4367-9063-A120244FBEC", []), ("no guid", []), ("", []),
])
def test_guids_in_text(text, expected):
    assert guids_in_text(text) == expected


def test_guids_in_text_limits_and_types():
    many = " ".join(["{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"] * (MAX_GUIDS_PER_TEXT + 5))
    assert len(guids_in_text(many)) == MAX_GUIDS_PER_TEXT and len(guids_in_text(many, limit=2)) == 2
    assert guids_in_text(many, limit=0) == [] and guids_in_text(None) == [] and guids_in_text(b"x") == []
    two = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7};{00000000-0000-0000-C000-000000000046}"
    assert [offset for offset, _g in guids_in_text(two)] == [0, 39]


@pytest.mark.parametrize("data, wide, expected", [
    (b"CoCreateInstance\x00junk", None, "CoCreateInstance"),
    ("WScript.Shell".encode("utf-16-le") + b"\x00\x00rest", None, "WScript.Shell"),
    ("WScript.Shell".encode("utf-16-le"), True, "WScript.Shell"),  # no terminator: cut at the data's end
    (b"abc", False, "abc"),
    (b"\x00abc", None, None),  # empty string
    (b"\x01\x02\x03\x00", None, None),  # not printable
    (b"\xff\xfe\x00", False, None),  # not UTF-8
    (b"\x00\xd8\x00\x00", True, None),  # a lone surrogate is not UTF-16
    (b"", None, None), ("text", None, None),
])
def test_decode_c_string(data, wide, expected):
    assert decode_c_string(data, wide=wide) == expected


def test_decode_c_string_limits():
    assert decode_c_string(b"a" * 50, max_chars=10) == "a" * 10
    assert decode_c_string("ab".encode("utf-16-le") * 20, max_chars=3) == "aba"
    assert decode_c_string(b"abc", max_chars=0) is None
    assert decode_c_string(memoryview(b"tab\there\x00")) == "tab\there"
    assert is_plausible_text("x y") and not is_plausible_text("") and not is_plausible_text("a\nb")


def test_decode_c_string_fuzz():
    rng = random.Random(7)
    for _ in range(2000):
        data = rng.randbytes(rng.randrange(0, 40))
        result = decode_c_string(data, wide=rng.choice([None, True, False]), max_chars=rng.randrange(0, 30))
        assert result is None or (isinstance(result, str) and is_plausible_text(result))


def test_a_cap_inside_a_utf8_character_cuts_the_string_instead_of_dropping_it():
    text = "\u00e9" * 600  # two bytes per character
    raw = text.encode("utf-8")
    assert decode_c_string(raw[:1023], wide=False, max_chars=512) == "\u00e9" * 511  # cut inside the 512th
    assert decode_c_string(raw, wide=False, max_chars=512) == "\u00e9" * 512  # max_chars counts characters
    emoji = ("ab" + "\U0001F600" + "c").encode("utf-8")
    for cut in range(3, 6):  # each cut inside the four-byte character drops only that character
        assert decode_c_string(emoji[:cut], wide=False) == "ab"
    assert decode_c_string(emoji, wide=False, max_chars=3) == "ab\U0001F600"
    assert decode_c_string(b"abc\x80", wide=False) is None  # a stray continuation byte is still invalid
    assert decode_c_string(b"ab\xe9\x00", wide=False) is None  # and so is a short character before the NUL
    assert decode_c_string(b"a" * 10 + b"\xff\x00", wide=False, max_chars=5) == "aaaaa"  # bad byte past the cap


def test_a_cap_between_the_halves_of_a_surrogate_pair_cuts_the_string():
    wide = ("a" + "\U0001F600").encode("utf-16-le")
    assert decode_c_string(wide, wide=True, max_chars=2) == "a"
    assert decode_c_string(wide, wide=True, max_chars=3) == "a\U0001F600"
    assert decode_c_string(wide[:4] + b"\x00\x00", wide=True) is None  # a lone high surrogate before the NUL
