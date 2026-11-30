"""Bounds-checked access to an immutable byte buffer.

Every accessor validates the requested range before it touches the buffer,
so a bad offset or length surfaces as :class:`~.errors.ParseError`, never as
``IndexError`` or ``struct.error``.
"""

from __future__ import annotations

import struct
from typing import Union

from .errors import ParseError

__all__ = ["Buffer", "ByteReader", "as_bytes"]

Buffer = Union[bytes, bytearray, memoryview]


def as_bytes(data: object, what: str = "data") -> bytes:
    """``data`` as immutable ``bytes``; :class:`ParseError` for anything that is not a byte buffer."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    if isinstance(data, memoryview):
        try:
            return data.tobytes()
        except (TypeError, ValueError) as exc:  # released view, exotic format
            raise ParseError(f"{what} is not a readable byte buffer: {exc}") from None
    raise ParseError(f"{what} must be bytes, bytearray or memoryview, not {type(data).__name__}")


class ByteReader:
    """Random-access reader with explicit bounds checks (little-endian by default)."""

    __slots__ = ("_data",)

    def __init__(self, data: Buffer) -> None:
        self._data = as_bytes(data)

    def __len__(self) -> int:
        return len(self._data)

    @property
    def data(self) -> bytes:
        return self._data

    def contains(self, offset: int, size: int) -> bool:
        """True when ``[offset, offset + size)`` lies inside the buffer."""
        return (isinstance(offset, int) and isinstance(size, int) and not isinstance(offset, bool)
                and not isinstance(size, bool) and offset >= 0 and size >= 0 and offset + size <= len(self._data))

    def require(self, offset: int, size: int) -> None:
        """Raise :class:`ParseError` unless ``[offset, offset + size)`` lies inside the buffer."""
        if not self.contains(offset, size):
            raise ParseError(f"read of {size!r} byte(s) at offset {offset!r} is outside the "
                             f"{len(self._data)}-byte buffer")

    def u8(self, offset: int) -> int:
        self.require(offset, 1)
        return self._data[offset]

    def u16(self, offset: int, big_endian: bool = False) -> int:
        return self.unpack(_U16_BE if big_endian else _U16_LE, offset)[0]

    def u32(self, offset: int, big_endian: bool = False) -> int:
        return self.unpack(_U32_BE if big_endian else _U32_LE, offset)[0]

    def u64(self, offset: int, big_endian: bool = False) -> int:
        return self.unpack(_U64_BE if big_endian else _U64_LE, offset)[0]

    def bytes_at(self, offset: int, size: int) -> bytes:
        self.require(offset, size)
        return self._data[offset:offset + size]

    def unpack(self, layout: struct.Struct, offset: int) -> tuple:
        """``layout.unpack_from`` after checking that ``layout.size`` bytes are available at ``offset``."""
        self.require(offset, layout.size)
        return layout.unpack_from(self._data, offset)

    def aligned_offsets(self, size: int, alignment: int, base: int = 0) -> range:
        """Offsets ``o`` with ``(base + o) % alignment == 0`` whose ``size``-byte window is in bounds.

        Indexing the buffer anywhere in ``[o, o + size)`` for an ``o`` of the
        returned range cannot fail.
        """
        if size <= 0 or alignment <= 0 or base < 0:
            raise ValueError("size and alignment must be positive and base must not be negative")
        first = (-base) % alignment
        return range(first, len(self._data) - size + 1, alignment)


_U16_LE = struct.Struct("<H")
_U16_BE = struct.Struct(">H")
_U32_LE = struct.Struct("<I")
_U32_BE = struct.Struct(">I")
_U64_LE = struct.Struct("<Q")
_U64_BE = struct.Struct(">Q")
