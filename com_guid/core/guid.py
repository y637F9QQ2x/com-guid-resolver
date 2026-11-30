"""The GUID value type (Microsoft mixed-endian layout) and a structural GUID scanner.

In memory a GUID is ``struct { uint32 Data1; uint16 Data2; uint16 Data3;
uint8 Data4[8]; }`` on a little-endian machine: ``Data1``-``Data3`` are stored
little-endian, ``Data4`` byte by byte (the "mixed-endian" layout that Python's
``uuid.UUID(bytes_le=...)`` also uses).  The text form is the registry form
``{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}``.
"""

from __future__ import annotations

import re
import struct
import uuid
from dataclasses import dataclass
from itertools import islice
from typing import FrozenSet, Iterable, Iterator, List, Tuple

from .errors import ParseError
from .reader import ByteReader

__all__ = [
    "GUID",
    "GUID_SIZE",
    "MAX_ALIGNMENT",
    "MAX_SCAN_RESULTS",
    "MAX_TEXT_LENGTH",
    "MIN_DISTINCT_BYTES",
    "NULL_GUID",
    "OLE_DATA4",
    "RFC_VERSIONS",
    "VARIANT_FUTURE",
    "VARIANT_MICROSOFT",
    "VARIANT_NCS",
    "VARIANT_RFC4122",
    "check_alignment",
    "iter_guids",
    "plausible_guid_bytes",
    "scan_guids",
    "variant_of",
]

GUID_SIZE = 16
#: Longest text :meth:`GUID.from_string` looks at (the registry form has 38 characters).
MAX_TEXT_LENGTH = 128
#: ``Data4`` of the classic OLE/COM GUIDs ``{xxxxxxxx-xxxx-xxxx-C000-000000000046}`` (IUnknown, IDispatch, ...).
OLE_DATA4 = bytes.fromhex("C000000000000046")
#: UUID versions accepted by the scanner by default (RFC 4122: time, DCE, MD5, random, SHA-1).
RFC_VERSIONS: FrozenSet[int] = frozenset(range(1, 6))
#: An RFC 4122 candidate needs at least this many distinct byte values among its 16 bytes.  Every RFC 4122
#: GUID of the bundled database passes; repetitive data (padding, small-integer tables) does not.
MIN_DISTINCT_BYTES = 6
MAX_SCAN_RESULTS = 1_000_000
MAX_ALIGNMENT = 4096

# The variant names of the uuid module, so that GUID.variant == uuid.UUID(bytes_le=...).variant.
VARIANT_NCS = uuid.RESERVED_NCS
VARIANT_RFC4122 = uuid.RFC_4122
VARIANT_MICROSOFT = uuid.RESERVED_MICROSOFT
VARIANT_FUTURE = uuid.RESERVED_FUTURE

_LAYOUT = struct.Struct("<IHH8s")
_DASHED = re.compile(r"([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{12})")
_COMPACT = re.compile(r"[0-9A-Fa-f]{32}")


def variant_of(byte: int) -> str:
    """The variant encoded by the top bits of ``Data4[0]``."""
    if not byte & 0x80:
        return VARIANT_NCS
    if not byte & 0x40:
        return VARIANT_RFC4122
    if not byte & 0x20:
        return VARIANT_MICROSOFT
    return VARIANT_FUTURE


@dataclass(frozen=True, order=True, repr=False)
class GUID:
    """An immutable GUID; ordering follows the registry text form."""

    data1: int
    data2: int
    data3: int
    data4: bytes

    def __post_init__(self) -> None:
        for name, value, bits in (("data1", self.data1, 32), ("data2", self.data2, 16), ("data3", self.data3, 16)):
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{name} must be an int, not {type(value).__name__}")
            if not 0 <= value < (1 << bits):
                raise ValueError(f"{name} {value:#x} does not fit in {bits} bits")
        data4 = self.data4
        if isinstance(data4, (bytearray, memoryview)):
            data4 = bytes(data4)
            object.__setattr__(self, "data4", data4)
        if not isinstance(data4, bytes):
            raise TypeError(f"data4 must be bytes, not {type(data4).__name__}")
        if len(data4) != 8:
            raise ValueError(f"data4 must be 8 bytes, not {len(data4)}")

    # -- binary form

    @classmethod
    def from_bytes(cls, data: object, offset: int = 0) -> "GUID":
        """Decode the 16 bytes at ``offset`` (mixed-endian); :class:`ParseError` if they are not there."""
        data1, data2, data3, data4 = ByteReader(data).unpack(_LAYOUT, offset)  # type: ignore[arg-type]
        return cls(data1, data2, data3, data4)

    def to_bytes(self) -> bytes:
        """The 16-byte in-memory form (inverse of :meth:`from_bytes`)."""
        return _LAYOUT.pack(self.data1, self.data2, self.data3, self.data4)

    # -- text form

    @classmethod
    def from_string(cls, text: object) -> "GUID":
        """Parse ``{8-4-4-4-12}``, ``8-4-4-4-12`` or 32 hex digits (case-insensitive, outer whitespace ignored)."""
        if not isinstance(text, str):
            raise ParseError(f"a GUID string is expected, not {type(text).__name__}")
        if len(text) > MAX_TEXT_LENGTH:
            raise ParseError(f"GUID text of {len(text)} characters is too long")
        body = text.strip()
        if body.startswith("{") != body.endswith("}"):
            raise ParseError(f"unbalanced braces in GUID text {text!r}")
        if body.startswith("{"):
            body = body[1:-1]
        match = _DASHED.fullmatch(body)
        if match is not None:
            digits = "".join(match.groups())
        elif _COMPACT.fullmatch(body) is not None:
            digits = body
        else:
            raise ParseError(f"not a GUID: {text!r}")
        return cls(int(digits[0:8], 16), int(digits[8:12], 16), int(digits[12:16], 16), bytes.fromhex(digits[16:]))

    def to_string(self, braces: bool = True, uppercase: bool = True) -> str:
        """``{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`` (the registry form)."""
        tail = self.data4.hex()
        text = f"{self.data1:08x}-{self.data2:04x}-{self.data3:04x}-{tail[:4]}-{tail[4:]}"
        if uppercase:
            text = text.upper()
        return "{" + text + "}" if braces else text

    def to_identifier(self) -> str:
        """``XXXXXXXX_XXXX_XXXX_XXXX_XXXXXXXXXXXX``: the GUID as part of a symbol or type name."""
        return self.to_string(braces=False).replace("-", "_")

    def __str__(self) -> str:
        return self.to_string()

    def __repr__(self) -> str:
        return f"GUID('{self.to_string()}')"

    # -- uuid interoperability

    @classmethod
    def from_uuid(cls, value: uuid.UUID) -> "GUID":
        if not isinstance(value, uuid.UUID):
            raise TypeError(f"a uuid.UUID is expected, not {type(value).__name__}")
        return cls.from_bytes(value.bytes_le)

    def to_uuid(self) -> uuid.UUID:
        return uuid.UUID(bytes_le=self.to_bytes())

    # -- structure

    @property
    def version(self) -> int:
        """The version nibble (upper four bits of ``Data3``); meaningful for the RFC 4122 variant."""
        return self.data3 >> 12

    @property
    def variant(self) -> str:
        return variant_of(self.data4[0])

    @property
    def is_null(self) -> bool:
        return not (self.data1 or self.data2 or self.data3 or any(self.data4))

    def is_plausible(self, versions: Iterable[int] = RFC_VERSIONS, include_ole: bool = True) -> bool:
        """See :func:`plausible_guid_bytes`."""
        return plausible_guid_bytes(self.to_bytes(), versions, include_ole)


NULL_GUID = GUID(0, 0, 0, bytes(8))


def _version_set(versions: Iterable[int]) -> FrozenSet[int]:
    try:
        allowed = frozenset(versions)
    except TypeError:
        raise ValueError("versions must be an iterable of integers") from None
    if not all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 15 for v in allowed):
        raise ValueError("versions must be integers from 0 to 15")
    return allowed


def check_alignment(alignment: int) -> int:
    """Validate a scan alignment (1 to :data:`MAX_ALIGNMENT` bytes)."""
    if not isinstance(alignment, int) or isinstance(alignment, bool) or not 1 <= alignment <= MAX_ALIGNMENT:
        raise ValueError(f"alignment must be an integer from 1 to {MAX_ALIGNMENT}, not {alignment!r}")
    return alignment


def _check_base(base: int) -> int:
    if not isinstance(base, int) or isinstance(base, bool) or base < 0:
        raise ValueError(f"base must be a non-negative integer, not {base!r}")
    return base


def _check_limit(limit: int) -> int:
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError(f"max_results must be a non-negative integer, not {limit!r}")
    return limit


def plausible_guid_bytes(raw: bytes, versions: Iterable[int] = RFC_VERSIONS, include_ole: bool = True) -> bool:
    """Structural test for 16 bytes in memory order.

    Accepted are (a) the RFC 4122 variant (``Data4[0]`` is ``10xxxxxx``) with a
    version nibble (upper four bits of ``Data3``) from ``versions`` and at least
    :data:`MIN_DISTINCT_BYTES` distinct byte values, and (b) with
    ``include_ole`` the classic OLE GUIDs whose ``Data4`` is
    ``C0 00 00 00 00 00 00 46`` (Microsoft variant, e.g. IUnknown).
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) != GUID_SIZE:
        return False
    raw = bytes(raw)
    allowed = versions if isinstance(versions, frozenset) else _version_set(versions)
    if (raw[8] & 0xC0) == 0x80:
        return (raw[7] >> 4) in allowed and len(set(raw)) >= MIN_DISTINCT_BYTES
    return bool(include_ole) and raw[8:] == OLE_DATA4


def iter_guids(data: object, *, alignment: int = 16, base: int = 0, versions: Iterable[int] = RFC_VERSIONS,
               include_ole: bool = True, overlapping: bool = False) -> Iterator[Tuple[int, GUID]]:
    """Yield ``(address, GUID)`` for structurally plausible GUIDs in ``data``.

    ``data[0]`` is at address ``base``; only addresses that are multiples of
    ``alignment`` are tested (see :func:`plausible_guid_bytes`).  Results are
    in address order.  By default they never overlap: after a hit the scan
    continues 16 bytes further.  With ``overlapping`` every plausible window
    is reported, for callers that filter candidates before resolving overlaps
    (a window shifted against a real GUID can look plausible too).
    """
    reader = ByteReader(data)  # type: ignore[arg-type]
    check_alignment(alignment)
    _check_base(base)
    # Arguments are validated here, eagerly; the generator below only reads in-bounds windows.
    return _iter_guids(reader, alignment, base, _version_set(versions), bool(include_ole), bool(overlapping))


def _iter_guids(reader: ByteReader, alignment: int, base: int, allowed: FrozenSet[int],
                ole: bool, overlapping: bool) -> Iterator[Tuple[int, GUID]]:
    buf = reader.data
    next_free = 0
    for off in reader.aligned_offsets(GUID_SIZE, alignment, base):
        if off < next_free:
            continue
        marker = buf[off + 8]
        if (marker & 0xC0) == 0x80:
            if (buf[off + 7] >> 4) not in allowed:
                continue
            raw = buf[off:off + GUID_SIZE]
            if len(set(raw)) < MIN_DISTINCT_BYTES:
                continue
        elif marker == 0xC0 and ole:
            raw = buf[off:off + GUID_SIZE]
            if raw[8:] != OLE_DATA4:
                continue
        else:
            continue
        yield base + off, GUID.from_bytes(raw)
        if not overlapping:
            next_free = off + GUID_SIZE


def scan_guids(data: object, *, alignment: int = 16, base: int = 0, versions: Iterable[int] = RFC_VERSIONS,
               include_ole: bool = True, max_results: int = MAX_SCAN_RESULTS,
               overlapping: bool = False) -> List[Tuple[int, GUID]]:
    """All plausible GUIDs at ``alignment``-aligned addresses (at most ``max_results``; see :func:`iter_guids`)."""
    _check_limit(max_results)
    return list(islice(iter_guids(data, alignment=alignment, base=base, versions=versions,
                                  include_ole=include_ole, overlapping=overlapping), max_results))
