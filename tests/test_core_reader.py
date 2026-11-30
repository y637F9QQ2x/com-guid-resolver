"""Bounds-checked ByteReader."""

import struct

import pytest

from com_guid.core.errors import ParseError
from com_guid.core.reader import ByteReader, as_bytes

DATA = bytes(range(16))


def test_integer_reads_little_and_big_endian():
    reader = ByteReader(DATA)
    assert len(reader) == 16 and reader.data == DATA
    assert reader.u8(0) == 0 and reader.u8(15) == 15
    assert reader.u16(1) == 0x0201 and reader.u16(1, big_endian=True) == 0x0102
    assert reader.u32(4) == 0x07060504 and reader.u32(4, big_endian=True) == 0x04050607
    assert reader.u64(8) == 0x0F0E0D0C0B0A0908 and reader.u64(8, big_endian=True) == 0x08090A0B0C0D0E0F
    assert reader.bytes_at(3, 4) == b"\x03\x04\x05\x06"
    assert reader.bytes_at(16, 0) == b""
    assert reader.unpack(struct.Struct("<HH"), 0) == (0x0100, 0x0302)


@pytest.mark.parametrize("call", [
    lambda r: r.u8(16), lambda r: r.u8(-1), lambda r: r.u16(15), lambda r: r.u32(13), lambda r: r.u64(9),
    lambda r: r.bytes_at(10, 7), lambda r: r.bytes_at(0, -1), lambda r: r.bytes_at(17, 0),
    lambda r: r.u8(True), lambda r: r.u32("0"), lambda r: r.bytes_at(0, 2 ** 70), lambda r: r.u16(None),
    lambda r: r.unpack(struct.Struct("<Q"), 9), lambda r: r.require(-5, 1),
])
def test_out_of_range_reads_raise_parse_error(call):
    with pytest.raises(ParseError):
        call(ByteReader(DATA))


def test_contains_and_require():
    reader = ByteReader(DATA)
    assert reader.contains(0, 16) and reader.contains(16, 0)
    assert not reader.contains(1, 16) and not reader.contains(-1, 1) and not reader.contains(0, -1)
    assert not reader.contains(False, 1) and not reader.contains(0, True)
    reader.require(15, 1)


def test_accepts_buffer_types_and_copies_them():
    source = bytearray(DATA)
    reader = ByteReader(source)
    source[0] = 0xFF
    assert reader.u8(0) == 0  # an immutable copy was taken
    assert ByteReader(memoryview(DATA)).u32(0) == 0x03020100


@pytest.mark.parametrize("value", [None, "abc", 5, [1, 2], 3.0])
def test_rejects_non_buffers(value):
    with pytest.raises(ParseError):
        ByteReader(value)
    with pytest.raises(ParseError):
        as_bytes(value)


def test_released_memoryview_is_a_parse_error():
    view = memoryview(bytearray(4))
    view.release()
    with pytest.raises(ParseError):
        as_bytes(view)


def test_as_bytes_passes_bytes_through():
    assert as_bytes(DATA) is DATA
    assert as_bytes(bytearray(b"ab")) == b"ab"


@pytest.mark.parametrize("length, size, alignment, base, expected", [
    (64, 16, 16, 0, [0, 16, 32, 48]),
    (64, 16, 16, 4, [12, 28, 44]),
    (40, 16, 4, 0, [0, 4, 8, 12, 16, 20, 24]),
    (40, 16, 4, 2, [2, 6, 10, 14, 18, 22]),
    (15, 16, 1, 0, []),
    (16, 16, 1, 0, [0]),
    (0, 16, 4, 0, []),
    (64, 16, 32, 0x1010, [16, 48]),
])
def test_aligned_offsets(length, size, alignment, base, expected):
    assert list(ByteReader(bytes(length)).aligned_offsets(size, alignment, base)) == expected


@pytest.mark.parametrize("size, alignment, base", [(0, 4, 0), (16, 0, 0), (16, 4, -1), (-1, 1, 0)])
def test_aligned_offsets_rejects_bad_arguments(size, alignment, base):
    with pytest.raises(ValueError):
        ByteReader(DATA).aligned_offsets(size, alignment, base)
