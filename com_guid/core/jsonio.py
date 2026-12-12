"""Size-capped decoding and deterministic encoding of (optionally gzip-compressed) JSON documents.

Inputs may come from users (extra GUID databases), so decoding is strict and
bounded: the inflated size and the number of gzip members are capped,
integers may not be longer than :data:`MAX_INT_DIGITS` digits, floats,
``NaN``/``Infinity`` and duplicate object keys are rejected, the number of JSON
values can be capped before anything is decoded, and excessive nesting is
reported as :class:`~.errors.ParseError` instead of ``RecursionError``.
This module works on bytes only: user files are read (with a size cap) and
written by the plugin's ``storage`` module.
"""

from __future__ import annotations

import gzip
import json
import zlib
from typing import Any, Dict, List, Optional, Tuple

from .errors import ParseError

__all__ = [
    "GZIP_MAGIC",
    "MAX_GZIP_MEMBERS",
    "MAX_INT_DIGITS",
    "decode_json",
    "decompress_capped",
    "encode_json",
]

GZIP_MAGIC = b"\x1f\x8b"
MAX_GZIP_MEMBERS = 64
MAX_INT_DIGITS = 32


def decompress_capped(blob: bytes, limit: int) -> bytes:
    """Inflate a gzip stream (one or more members) without producing more than ``limit`` bytes."""
    if limit < 0:
        raise ValueError("limit must not be negative")
    parts: List[bytes] = []
    total = 0
    data = bytes(blob)
    members = 0
    while data:
        if data[:2] != GZIP_MAGIC:
            if members and not data.strip(b"\x00"):
                break  # zero padding after the last member, as gzip(1) accepts it
            raise ParseError("trailing data after the gzip stream" if members else "not a gzip stream")
        members += 1
        if members > MAX_GZIP_MEMBERS:
            raise ParseError(f"more than {MAX_GZIP_MEMBERS} gzip members")
        inflater = zlib.decompressobj(wbits=31)
        try:
            chunk = inflater.decompress(data, limit - total + 1)  # max_length >= 1: 0 would mean "unlimited"
        except zlib.error as exc:
            raise ParseError(f"corrupt gzip stream: {exc}") from None
        total += len(chunk)
        if total > limit or inflater.unconsumed_tail:
            raise ParseError(f"the inflated document is larger than {limit} bytes")
        if not inflater.eof:
            raise ParseError("truncated gzip stream")
        parts.append(chunk)
        data = inflater.unused_data
    return b"".join(parts)


def _parse_int(text: str) -> int:
    if len(text) > MAX_INT_DIGITS:
        raise ParseError(f"integer with {len(text)} digits")
    return int(text)


def _reject_float(text: str) -> float:
    raise ParseError(f"unexpected floating-point number {text[:32]!r}")


def _reject_constant(text: str) -> float:
    raise ParseError(f"unexpected constant {text!r}")


def _unique_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key[:64]!r}")
        result[key] = value
    return result


def decode_json(blob: object, *, max_bytes: int, what: str = "document", max_values: Optional[int] = None) -> Any:
    """Decode a JSON document that may be gzip-compressed (detected by its magic bytes).

    ``max_bytes`` caps both the input and the inflated size.  ``max_values``
    (``None``: no cap) bounds the number of ``,``, ``[`` and ``{`` bytes of the
    inflated document, an upper bound of the number of JSON values it can
    create, so that a small file cannot make the decoder build millions of
    objects; it is checked before anything is decoded.
    """
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise ParseError(f"{what} must be bytes, not {type(blob).__name__}")
    data = bytes(blob)
    if len(data) > max_bytes:
        raise ParseError(f"{what} is larger than {max_bytes} bytes")
    if data[:2] == GZIP_MAGIC:
        data = decompress_capped(data, max_bytes)
    if max_values is not None and data.count(b",") + data.count(b"[") + data.count(b"{") > max_values:
        raise ParseError(f"{what} holds more JSON values than its size limits allow")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ParseError(f"{what} is not UTF-8 ({exc.reason} at byte {exc.start})") from None
    try:
        return json.loads(text, parse_int=_parse_int, parse_float=_reject_float, parse_constant=_reject_constant,
                          object_pairs_hook=_unique_keys)
    except RecursionError:
        raise ParseError(f"{what} is nested too deeply") from None
    except ParseError as exc:
        raise ParseError(f"{what}: {exc}") from None
    except ValueError as exc:  # json.JSONDecodeError
        raise ParseError(f"{what} is not valid JSON: {exc}") from None


def encode_json(document: Any, *, compress: bool) -> bytes:
    """Compact, ASCII-only JSON (keys in insertion order) plus a newline; gzip with mtime 0 if ``compress``.

    The JSON text is deterministic; compressed bytes can still differ between zlib builds.
    """
    text = json.dumps(document, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    data = text.encode("ascii") + b"\n"
    return gzip.compress(data, compresslevel=9, mtime=0) if compress else data
