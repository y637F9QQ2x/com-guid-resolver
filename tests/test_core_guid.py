"""GUID value type and the structural scanner."""

import random
import uuid

import pytest

from com_guid.core.errors import ParseError
from com_guid.core.guid import (GUID, MAX_ALIGNMENT, MAX_TEXT_LENGTH, MIN_DISTINCT_BYTES, NULL_GUID, OLE_DATA4,
                                RFC_VERSIONS, VARIANT_FUTURE, VARIANT_MICROSOFT, VARIANT_NCS, VARIANT_RFC4122,
                                check_alignment, iter_guids, plausible_guid_bytes, scan_guids, variant_of)

# Known answers from the Windows SDK headers (unknwn.h, oaidl.h, wbemcli.h) with their in-memory bytes.
IUNKNOWN = "{00000000-0000-0000-C000-000000000046}"
IUNKNOWN_BYTES = bytes.fromhex("00000000" "0000" "0000" "C000000000000046")
IDISPATCH = "{00020400-0000-0000-C000-000000000046}"
IDISPATCH_BYTES = bytes.fromhex("00040200" "0000" "0000" "C000000000000046")
WBEMLOCATOR = "{4590F811-1D3A-11D0-891F-00AA004B2E24}"
WBEMLOCATOR_BYTES = bytes.fromhex("11F89045" "3A1D" "D011" "891F00AA004B2E24")


def rfc_bytes(rng, version=4):
    """Random GUID bytes with the RFC 4122 variant and ``version`` (enough distinct bytes)."""
    while True:
        raw = bytearray(rng.randbytes(16))
        raw[7] = (raw[7] & 0x0F) | (version << 4)
        raw[8] = (raw[8] & 0x3F) | 0x80
        if len(set(raw)) >= MIN_DISTINCT_BYTES:
            return bytes(raw)


# --------------------------------------------------------------------------- known answers


@pytest.mark.parametrize("text, raw, fields", [
    (IUNKNOWN, IUNKNOWN_BYTES, (0, 0, 0, bytes.fromhex("C000000000000046"))),
    (IDISPATCH, IDISPATCH_BYTES, (0x00020400, 0, 0, bytes.fromhex("C000000000000046"))),
    (WBEMLOCATOR, WBEMLOCATOR_BYTES, (0x4590F811, 0x1D3A, 0x11D0, bytes.fromhex("891F00AA004B2E24"))),
])
def test_known_answers(text, raw, fields):
    guid = GUID.from_string(text)
    assert (guid.data1, guid.data2, guid.data3, guid.data4) == fields
    assert guid.to_bytes() == raw
    assert GUID.from_bytes(raw) == guid
    assert guid.to_string() == text
    assert str(guid) == text
    assert repr(guid) == f"GUID('{text}')"


def test_iid_iunknown_is_microsoft_variant_and_wbemlocator_is_rfc4122_version1():
    assert GUID.from_string(IUNKNOWN).variant == VARIANT_MICROSOFT
    locator = GUID.from_string(WBEMLOCATOR)
    assert locator.variant == VARIANT_RFC4122 and locator.version == 1


def test_matches_python_uuid_bytes_le_layout():
    rng = random.Random(42)
    for _ in range(2000):
        raw = rng.randbytes(16)
        guid = GUID.from_bytes(raw)
        reference = uuid.UUID(bytes_le=raw)
        assert guid.to_uuid() == reference
        assert GUID.from_uuid(reference) == guid
        assert guid.to_string(braces=False, uppercase=False) == str(reference)
        assert guid.variant == reference.variant
        if reference.variant == uuid.RFC_4122:
            assert guid.version == reference.version
        assert GUID.from_string(str(reference)) == guid


def test_from_uuid_rejects_other_types():
    with pytest.raises(TypeError):
        GUID.from_uuid("00000000-0000-0000-C000-000000000046")


# --------------------------------------------------------------------------- binary form


def test_from_bytes_with_offset_and_buffer_types():
    blob = b"\xAA" * 5 + WBEMLOCATOR_BYTES + b"\xBB"
    expected = GUID.from_string(WBEMLOCATOR)
    assert GUID.from_bytes(blob, 5) == expected
    assert GUID.from_bytes(bytearray(blob), 5) == expected
    assert GUID.from_bytes(memoryview(blob), 5) == expected


@pytest.mark.parametrize("data, offset", [
    (b"", 0), (b"\x00" * 15, 0), (b"\x00" * 16, 1), (b"\x00" * 16, -1), (b"\x00" * 32, 17),
    (b"\x00" * 16, 2 ** 64), (b"\x00" * 16, True), (b"\x00" * 16, "0"), (b"\x00" * 16, None),
])
def test_from_bytes_out_of_range_raises_parse_error(data, offset):
    with pytest.raises(ParseError):
        GUID.from_bytes(data, offset)


@pytest.mark.parametrize("data", [None, "00" * 16, 16, [0] * 16, object()])
def test_from_bytes_rejects_non_buffers(data):
    with pytest.raises(ParseError):
        GUID.from_bytes(data)


def test_round_trip_bytes():
    rng = random.Random(42)
    for _ in range(2000):
        raw = rng.randbytes(16)
        assert GUID.from_bytes(raw).to_bytes() == raw


# --------------------------------------------------------------------------- text form


@pytest.mark.parametrize("text", [
    "{4590F811-1D3A-11D0-891F-00AA004B2E24}",
    "4590F811-1D3A-11D0-891F-00AA004B2E24",
    "{4590f811-1d3a-11d0-891f-00aa004b2e24}",
    "4590f811-1D3A-11d0-891F-00aa004B2E24",
    "  {4590F811-1D3A-11D0-891F-00AA004B2E24}\n",
    "4590F8111D3A11D0891F00AA004B2E24",
    "{4590f8111d3a11d0891f00aa004b2e24}",
])
def test_from_string_accepted_forms(text):
    assert GUID.from_string(text) == GUID.from_string(WBEMLOCATOR)


@pytest.mark.parametrize("text", [
    "", "{}", "{", "}", "{4590F811-1D3A-11D0-891F-00AA004B2E24", "4590F811-1D3A-11D0-891F-00AA004B2E24}",
    "{{4590F811-1D3A-11D0-891F-00AA004B2E24}}", "4590F811-1D3A-11D0-891F-00AA004B2E2", "4590F811-1D3A-11D0-891F-00AA004B2E245",
    "4590F81-11D3A-11D0-891F-00AA004B2E24", "4590F811-1D3A-11D0-891F00-AA004B2E24", "4590F811_1D3A_11D0_891F_00AA004B2E24",
    "4590G811-1D3A-11D0-891F-00AA004B2E24", "0x4590F811-1D3A-11D0-891F-00AA004B2E24", "{ 4590F811-1D3A-11D0-891F-00AA004B2E24 }",
    "4590F811-1D3A-11D0-891F-00AA004B2E2٤", "٤590F811-1D3A-11D0-891F-00AA004B2E24", "4590F811 1D3A 11D0 891F 00AA004B2E24",
    "4590F811-1D3A-11D0-891F-00AA004B2E24-", "+590F811-1D3A-11D0-891F-00AA004B2E24", "4590F811-1D3A-11D0-891F-00AA004B2E24\x00",
    "(4590F811-1D3A-11D0-891F-00AA004B2E24)", "4590F8111D3A11D0891F00AA004B2E2", "x" * (MAX_TEXT_LENGTH + 1),
    " " * 200 + "4590F811-1D3A-11D0-891F-00AA004B2E24",
])
def test_from_string_rejects_malformed_text(text):
    with pytest.raises(ParseError):
        GUID.from_string(text)


@pytest.mark.parametrize("value", [None, 1, b"{4590F811-1D3A-11D0-891F-00AA004B2E24}", ["x"], 1.5])
def test_from_string_rejects_non_strings(value):
    with pytest.raises(ParseError):
        GUID.from_string(value)


def test_to_string_variants_and_identifier():
    guid = GUID.from_string(WBEMLOCATOR)
    assert guid.to_string(braces=False) == "4590F811-1D3A-11D0-891F-00AA004B2E24"
    assert guid.to_string(uppercase=False) == "{4590f811-1d3a-11d0-891f-00aa004b2e24}"
    assert guid.to_identifier() == "4590F811_1D3A_11D0_891F_00AA004B2E24"
    assert ("CLSID_" + guid.to_identifier()).isidentifier()  # used as the tail of a symbol name


def test_text_round_trip():
    rng = random.Random(42)
    for _ in range(2000):
        guid = GUID.from_bytes(rng.randbytes(16))
        for braces in (True, False):
            for upper in (True, False):
                assert GUID.from_string(guid.to_string(braces=braces, uppercase=upper)) == guid
        assert GUID.from_string(guid.to_identifier().replace("_", "-")) == guid


# --------------------------------------------------------------------------- value semantics


def test_construction_validation():
    assert GUID(1, 2, 3, bytearray(8)).data4 == bytes(8)
    assert GUID(1, 2, 3, memoryview(bytes(8))).data4 == bytes(8)
    with pytest.raises(TypeError):
        GUID("1", 2, 3, bytes(8))
    with pytest.raises(TypeError):
        GUID(True, 2, 3, bytes(8))
    with pytest.raises(TypeError):
        GUID(1, 2, 3, "00000000")
    with pytest.raises(ValueError):
        GUID(1 << 32, 0, 0, bytes(8))
    with pytest.raises(ValueError):
        GUID(-1, 0, 0, bytes(8))
    with pytest.raises(ValueError):
        GUID(0, 1 << 16, 0, bytes(8))
    with pytest.raises(ValueError):
        GUID(0, 0, 1 << 16, bytes(8))
    with pytest.raises(ValueError):
        GUID(0, 0, 0, bytes(7))
    with pytest.raises(ValueError):
        GUID(0, 0, 0, bytes(9))


def test_frozen_hashable_and_ordered_like_text():
    guid = GUID.from_string(IUNKNOWN)
    with pytest.raises(AttributeError):
        guid.data1 = 5
    assert {guid, GUID.from_string(IUNKNOWN)} == {guid}
    rng = random.Random(42)
    guids = [GUID.from_bytes(rng.randbytes(16)) for _ in range(500)]
    assert [str(g) for g in sorted(guids)] == sorted(str(g) for g in guids)


def test_null_guid():
    assert NULL_GUID.is_null and str(NULL_GUID) == "{00000000-0000-0000-0000-000000000000}"
    assert not GUID.from_string(IUNKNOWN).is_null
    assert not GUID(0, 0, 0, bytes(7) + b"\x01").is_null


@pytest.mark.parametrize("byte, variant", [
    (0x00, VARIANT_NCS), (0x7F, VARIANT_NCS), (0x80, VARIANT_RFC4122), (0xBF, VARIANT_RFC4122),
    (0xC0, VARIANT_MICROSOFT), (0xDF, VARIANT_MICROSOFT), (0xE0, VARIANT_FUTURE), (0xFF, VARIANT_FUTURE),
])
def test_variant_boundaries(byte, variant):
    assert variant_of(byte) == variant


def test_variant_of_every_byte_matches_uuid():
    for byte in range(256):
        raw = bytes(8) + bytes([byte]) + bytes(7)
        assert variant_of(byte) == uuid.UUID(bytes_le=raw).variant


# --------------------------------------------------------------------------- plausibility heuristic


def test_plausible_rfc_versions():
    rng = random.Random(42)
    for version in range(16):
        raw = rfc_bytes(rng, version)
        assert plausible_guid_bytes(raw) is (version in RFC_VERSIONS)
        assert plausible_guid_bytes(raw, versions=[version]) is True
        assert GUID.from_bytes(raw).is_plausible(versions=range(16)) is True


def test_plausible_requires_rfc_variant_bits():
    rng = random.Random(42)
    raw = bytearray(rfc_bytes(rng, 4))
    for marker in (0x00, 0x7F, 0xC1, 0xE0, 0xFF):
        raw[8] = marker
        assert plausible_guid_bytes(bytes(raw)) is False


def test_plausible_ole_form():
    assert plausible_guid_bytes(IUNKNOWN_BYTES) is True
    assert plausible_guid_bytes(IDISPATCH_BYTES) is True
    assert plausible_guid_bytes(IUNKNOWN_BYTES, include_ole=False) is False
    assert GUID.from_bytes(IUNKNOWN_BYTES).is_plausible(include_ole=False) is False
    near_miss = IUNKNOWN_BYTES[:15] + b"\x47"
    assert plausible_guid_bytes(near_miss) is False


def test_plausible_rejects_repetitive_bytes():
    raw = bytes([0x11] * 7 + [0x41, 0x80] + [0x11] * 7)  # version 4, RFC variant, 3 distinct values
    assert len(set(raw)) < MIN_DISTINCT_BYTES
    assert plausible_guid_bytes(raw) is False
    assert plausible_guid_bytes(bytes(16)) is False
    assert plausible_guid_bytes(b"\xFF" * 16) is False


@pytest.mark.parametrize("value", [b"", b"\x00" * 15, b"\x00" * 17, None, "0" * 16, 5])
def test_plausible_rejects_wrong_sizes_and_types(value):
    assert plausible_guid_bytes(value) is False


@pytest.mark.parametrize("versions", [[16], [-1], ["4"], [True], 5, None])
def test_bad_version_sets(versions):
    raw = WBEMLOCATOR_BYTES
    with pytest.raises(ValueError):
        plausible_guid_bytes(raw, versions=versions)
    with pytest.raises(ValueError):
        scan_guids(raw, versions=versions)


# --------------------------------------------------------------------------- scanner


def test_scan_finds_guids_at_16_byte_aligned_offsets():
    rng = random.Random(42)
    a, b = rfc_bytes(rng, 4), rfc_bytes(rng, 1)
    blob = bytes(16) + a + b"\x00" * 16 + IUNKNOWN_BYTES + b
    found = scan_guids(blob)
    assert found == [(16, GUID.from_bytes(a)), (48, GUID.from_bytes(IUNKNOWN_BYTES)), (64, GUID.from_bytes(b))]


def test_scan_alignment_controls_which_offsets_are_tested():
    # CLSID_WbemLocator: none of the windows starting at offsets 0-3 passes the heuristic, so even a
    # byte-granular scan finds exactly the planted GUID.
    raw = WBEMLOCATOR_BYTES
    blob = bytes(4) + raw + bytes(12)  # the GUID starts at offset 4
    assert scan_guids(blob) == []
    assert scan_guids(blob, alignment=4) == [(4, GUID.from_bytes(raw))]
    assert scan_guids(blob, alignment=8) == []
    assert scan_guids(blob, alignment=2) == [(4, GUID.from_bytes(raw))]
    assert scan_guids(blob, alignment=1) == [(4, GUID.from_bytes(raw))]


def test_byte_granular_scans_can_report_shifted_false_positives():
    # The heuristic only looks at two bytes and the byte variety, so random data shifted against a real
    # GUID can pass; this is why the plugin annotates database GUIDs only.
    rng = random.Random(42)
    raw = rfc_bytes(rng, 4)
    hits = scan_guids(bytes(4) + raw + bytes(12), alignment=1)
    assert hits[0][0] == 2 and hits[0][1] != GUID.from_bytes(raw)  # zeros + the GUID's first 14 bytes


def test_scan_alignment_is_relative_to_absolute_addresses():
    rng = random.Random(42)
    raw = rfc_bytes(rng, 4)
    blob = bytes(12) + raw
    # data[0] is at 0x1004, so offset 12 is the 16-aligned address 0x1010.
    assert scan_guids(blob, base=0x1004) == [(0x1010, GUID.from_bytes(raw))]
    assert scan_guids(blob, base=0x1000) == []


def test_scan_results_do_not_overlap():
    rng = random.Random(42)
    first, second = rfc_bytes(rng, 4), rfc_bytes(rng, 4)
    blob = first + second
    hits = scan_guids(blob, alignment=1)
    assert hits[0] == (0, GUID.from_bytes(first))
    assert all(b[0] - a[0] >= 16 for a, b in zip(hits, hits[1:]))
    assert (16, GUID.from_bytes(second)) in hits


def test_overlapping_mode_reports_every_plausible_window():
    rng = random.Random(42)
    raw = rfc_bytes(rng, 4)
    blob = bytes(4) + raw + bytes(12)
    greedy = scan_guids(blob, alignment=1)
    every = scan_guids(blob, alignment=1, overlapping=True)
    assert (4, GUID.from_bytes(raw)) in every and (4, GUID.from_bytes(raw)) not in greedy
    assert set(greedy) <= set(every) and len(every) > len(greedy)
    assert [a for a, _g in every] == sorted(a for a, _g in every)


def test_scan_ignores_truncated_tail_and_handles_empty_input():
    rng = random.Random(42)
    raw = rfc_bytes(rng, 4)
    assert scan_guids(raw[:15]) == []
    assert scan_guids(b"") == []
    assert scan_guids(bytes(16) + raw[:-1]) == []
    assert scan_guids(bytes(16) + raw) == [(16, GUID.from_bytes(raw))]


def test_scan_include_ole_and_versions_options():
    rng = random.Random(42)
    v6 = rfc_bytes(rng, 6)
    blob = IUNKNOWN_BYTES + v6
    assert [g for _a, g in scan_guids(blob)] == [GUID.from_bytes(IUNKNOWN_BYTES)]
    assert scan_guids(blob, include_ole=False) == []
    assert [a for a, _g in scan_guids(blob, versions=range(1, 9))] == [0, 16]


def test_scan_max_results():
    rng = random.Random(42)
    blob = b"".join(rfc_bytes(rng, 4) for _ in range(10))
    assert len(scan_guids(blob)) == 10
    assert len(scan_guids(blob, max_results=3)) == 3
    assert scan_guids(blob, max_results=0) == []


def test_scan_accepts_buffer_types():
    rng = random.Random(42)
    raw = rfc_bytes(rng, 4)
    assert scan_guids(bytearray(raw)) == scan_guids(memoryview(raw)) == scan_guids(raw)


@pytest.mark.parametrize("kwargs", [
    {"alignment": 0}, {"alignment": MAX_ALIGNMENT + 1}, {"alignment": True}, {"alignment": 4.0},
    {"base": -1}, {"base": 1.5}, {"base": False}, {"max_results": -1}, {"max_results": None},
])
def test_scan_rejects_bad_options(kwargs):
    with pytest.raises(ValueError):
        scan_guids(bytes(32), **kwargs)


@pytest.mark.parametrize("data", [None, "x" * 32, 7, [1, 2, 3]])
def test_scan_rejects_non_buffers(data):
    with pytest.raises(ParseError):
        scan_guids(data)


def test_iter_guids_validates_eagerly():
    with pytest.raises(ValueError):
        iter_guids(bytes(16), alignment=0)
    with pytest.raises(ParseError):
        iter_guids(None)


def test_check_alignment():
    assert check_alignment(1) == 1 and check_alignment(MAX_ALIGNMENT) == MAX_ALIGNMENT
    for bad in (0, -4, MAX_ALIGNMENT + 1, "4", None, True):
        with pytest.raises(ValueError):
            check_alignment(bad)


def test_ole_data4_constant():
    assert OLE_DATA4 == IUNKNOWN_BYTES[8:]
