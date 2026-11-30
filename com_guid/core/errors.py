"""Exceptions raised deliberately by the core.

Every parser in :mod:`..core` reports malformed or oversized input with
:class:`ParseError`.  Low-level failures (``IndexError``, ``struct.error``,
``zlib.error``, ``UnicodeDecodeError``, ``RecursionError`` ...) are caught at
the parser boundary and converted, so callers need a single ``except`` clause.
:class:`ParseError` derives from :class:`ValueError` so that generic
``except ValueError`` handlers keep working.
"""

from __future__ import annotations

__all__ = ["ComGuidError", "ParseError"]


class ComGuidError(Exception):
    """Base class of every exception raised on purpose by this package."""


class ParseError(ComGuidError, ValueError):
    """Untrusted input could not be parsed (bounds, format or hard-cap violation)."""
