"""GUIDs written as text, and the C strings that carry them.

COM-abusing code often holds a CLSID only as text: the elevation moniker
``Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}``, a
registry path such as ``Software\\Classes\\CLSID\\{...}\\InprocServer32`` or
the argument of ``CLSIDFromString``.  :func:`guids_in_text` finds them;
:func:`decode_c_string` turns the bytes at a string address into text.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .errors import ParseError
from .guid import GUID
from .reader import as_bytes

__all__ = [
    "MAX_GUIDS_PER_TEXT",
    "MAX_STRING_CHARS",
    "decode_c_string",
    "guids_in_text",
    "is_plausible_text",
]

MAX_STRING_CHARS = 1024
MAX_GUIDS_PER_TEXT = 32
_UTF8_MAX_BYTES = 4  # the longest UTF-8 encoding of one character
# 8-4-4-4-12 hex digits, optionally in braces, not glued to further hex digits or dashes.
_TEXT_GUID = re.compile(r"(?<![0-9A-Fa-f-])(\{?)([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                        r"[0-9A-Fa-f]{12})(\}?)(?![0-9A-Fa-f-])")


def guids_in_text(text: object, *, limit: int = MAX_GUIDS_PER_TEXT) -> List[Tuple[int, GUID]]:
    """``(character offset, GUID)`` of every ``{8-4-4-4-12}`` or ``8-4-4-4-12`` GUID in ``text``.

    The offset is that of the opening brace when there is one.  A brace on
    one side only is not part of the match.  Non-strings give ``[]``.
    """
    if not isinstance(text, str) or not text or limit <= 0:
        return []
    found: List[Tuple[int, GUID]] = []
    for match in _TEXT_GUID.finditer(text):
        opening, body, closing = match.groups()
        offset = match.start(2) - (1 if opening and closing else 0)
        found.append((offset, GUID.from_string(body)))
        if len(found) >= limit:
            break
    return found


def is_plausible_text(text: str) -> bool:
    """True for printable text (letters, digits, punctuation, spaces and tabs)."""
    return bool(text) and all(ch.isprintable() or ch == "\t" for ch in text)


def _without_partial_utf8(body: bytes) -> bytes:
    """``body`` without the bytes of a UTF-8 character that its end cuts short."""
    for back in range(1, min(_UTF8_MAX_BYTES - 1, len(body)) + 1):
        byte = body[-back]
        if byte & 0xC0 != 0x80:  # not a continuation byte: the first byte of the last character
            need = 1 if byte < 0xC0 else 2 if byte < 0xE0 else 3 if byte < 0xF0 else 4
            return body[:-back] if need > back else body
    return body


def decode_c_string(data: object, *, wide: Optional[bool] = None, max_chars: int = MAX_STRING_CHARS) -> Optional[str]:
    """The NUL-terminated string at the start of ``data``; ``None`` if there is no printable one.

    ``wide`` selects UTF-16LE (``True``) or ASCII/UTF-8 (``False``); ``None``
    tries UTF-16LE when the first byte is not zero and the second is.  At
    most ``max_chars`` characters are read; a string without a terminator in
    that range is cut at its end.
    """
    try:
        raw = as_bytes(data)
    except ParseError:
        return None
    if max_chars <= 0 or not raw:
        return None
    if wide is None:
        wide = len(raw) >= 2 and raw[1] == 0 and raw[0] != 0
    if wide:
        limit = min(len(raw) - len(raw) % 2, 2 * max_chars)
        end = next((i for i in range(0, limit, 2) if raw[i] == 0 and raw[i + 1] == 0), None)
        body = raw[:end if end is not None else limit]
        if end is None and len(body) >= 2 and 0xD8 <= body[-1] <= 0xDB:  # cut between the halves of a pair
            body = body[:-2]
        try:
            text = body.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    else:
        # max_chars counts characters, and a UTF-8 character takes up to 4 bytes.
        limit = min(len(raw), _UTF8_MAX_BYTES * max_chars)
        end = raw.find(b"\x00", 0, limit)
        body = raw[:end if end >= 0 else limit]
        if end < 0:  # a cut string drops the incomplete character at the cut
            body = _without_partial_utf8(body)
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            text = body[:exc.start].decode("utf-8")  # the bytes before the first bad one are valid
            if len(text) < max_chars:  # the bad byte lies inside the string, not beyond the cap
                return None
        text = text[:max_chars]
    return text if is_plausible_text(text) else None
