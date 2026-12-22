"""Markdown and plain-text reports of a run, of database searches and of the database itself.

Addresses in Markdown reports are ``binaryninja://?expr=0x...`` links, so a
click in Binary Ninja's report view navigates to the GUID or the call.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Sequence, Tuple, Union

from .comcalls import ComCall
from .database import GUIDDatabase, GUIDInfo
from .guid import GUID
from .naming import GuidAnnotation, OutputResult

__all__ = [
    "AnnotationResult",
    "AppliedCall",
    "MAX_LINKED_OCCURRENCES",
    "MAX_REPORT_ROWS",
    "StringGuid",
    "address_link",
    "database_markdown",
    "results_markdown",
    "results_plaintext",
    "search_markdown",
]

MAX_REPORT_ROWS = 2000
MAX_LINKED_OCCURRENCES = 5
_TYPE_SOURCES = MappingProxyType({"view": "type from the view", "known": "bundled vtable",
                                  "fallback": "IUnknown fallback"})


@dataclass(frozen=True)
class AppliedCall:
    """What was done for one call: the interface type given to the out-pointer and the variable name.

    ``outputs`` describes every out-pointer when the call has several (or
    when the adapter recorded them); the single-output fields remain for the
    primary out-pointer.
    """

    call: ComCall
    type_name: Optional[str] = None
    type_source: str = "none"
    variable: Optional[str] = None
    note: str = ""
    outputs: Tuple[OutputResult, ...] = ()


@dataclass(frozen=True)
class AnnotationResult:
    """A planned GUID annotation and what the run did with it (``named``, ``existing name kept: x`` ...)."""

    annotation: GuidAnnotation
    outcome: str = ""


@dataclass(frozen=True)
class StringGuid:
    """A GUID written as text in a string of the view."""

    address: int
    guid: GUID
    names: Tuple[GUIDInfo, ...] = ()
    text: str = ""
    outcome: str = ""


def address_link(address: int) -> str:
    """``[0x1400010a0](binaryninja://?expr=0x1400010a0)``: an address that Binary Ninja can navigate to."""
    return f"[0x{address:x}](binaryninja://?expr=0x{address:x})"


def _cell(value: object) -> str:
    """``value`` as inert Markdown text: text from the binary (strings, symbol names) must not become a link,
    inline HTML or a table break.  Backslash first, ``&`` before the entities that use it."""
    text = (str(value).replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`").replace("&", "&amp;")
            .replace("<", "&lt;").replace(">", "&gt;").replace("[", "\\[").replace("]", "\\]"))
    return " ".join(text.split())


class _Raw(str):
    """A table cell that is already Markdown (a link) and is not escaped."""


def _render(value: object) -> str:
    return str(value) if isinstance(value, _Raw) else _cell(value)


def _address(address: int, markdown: bool) -> str:
    return _Raw(address_link(address)) if markdown else f"0x{address:x}"


def _guid_cell(arg) -> str:
    if arg is None:
        return ""
    if arg.progid is not None and arg.info is None:
        return f"ProgID {arg.progid}"
    if arg.guid is None:
        return "?"
    return arg.symbol or str(arg.guid)


def _output_text(result: OutputResult) -> str:
    if result.typed_as:
        text = f"{result.typed_as}*"
        if result.variable:
            text = f"{result.variable}: {text}"
        text += f" ({_TYPE_SOURCES.get(result.source, result.source)})"
        if result.source == "fallback" and result.interface and result.interface != result.typed_as:
            text += f" for {result.interface}"
    else:
        text = result.interface or ""
    if result.note:
        text = f"{text}; {result.note}" if text else result.note
    if result.label:
        text = f"{result.label}: {text}"
    return text


def _result_text(applied: AppliedCall) -> str:
    if applied.outputs:
        text = "; ".join(_output_text(result) for result in applied.outputs)
        if applied.note:
            text = f"{text}; {applied.note}" if text else applied.note
    elif applied.type_name:
        text = f"{applied.type_name}*"
        if applied.variable:
            text = f"{applied.variable}: {text}"
        text += f" ({_TYPE_SOURCES.get(applied.type_source, applied.type_source)})"
        if applied.note:
            text += f"; {applied.note}"
    else:
        text = applied.call.interface or ""
        if applied.note:
            text = f"{text}; {applied.note}" if text else applied.note
    call = applied.call
    if call.multi_qi:
        text = (text + "; " if text else "") + "MULTI_QI: " + ", ".join(g.symbol or "IID ?" for g in call.multi_qi)
    if call.produced is not None and call.produced.resolved:
        produced = call.produced
        text = (text + "; " if text else "") + "writes " + (produced.symbol or f"ProgID {produced.progid}")
    if call.spec.wraps:
        text = (text + "; " if text else "") + f"wrapper of {call.spec.wraps}"
    return text


def _table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> List[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for row in rows[:MAX_REPORT_ROWS]:
        lines.append("| " + " | ".join(_render(c) for c in row) + " |")
    if len(rows) > MAX_REPORT_ROWS:
        lines.append(f"\n{len(rows) - MAX_REPORT_ROWS} more rows not shown.")
    return lines


AnnotationLike = Union[GuidAnnotation, AnnotationResult]


def _annotation_rows(annotations: Sequence[AnnotationLike], markdown: bool) -> List[Tuple[str, ...]]:
    rows = []
    for entry in annotations:
        item = entry.annotation if isinstance(entry, AnnotationResult) else entry
        outcome = entry.outcome if isinstance(entry, AnnotationResult) else ""
        others = ", ".join(info.symbol for info in item.names if info.symbol != item.symbol)
        kind = item.role if item.property_key is None else f"PKEY (pid {item.property_key[0]})"
        rows.append((_address(item.address, markdown), str(item.guid), item.symbol + ("" if item.known else
                                                                                       " (unknown)"),
                     kind, ", ".join(item.sources), others, outcome))
    return rows


def _call_rows(calls: Sequence[AppliedCall], markdown: bool) -> List[Tuple[str, ...]]:
    rows = []
    for applied in calls:
        call = applied.call
        iid = call.iid or call.libid or call.service or call.guid("GUID")
        rows.append((_address(call.site.address, markdown), call.site.function or "", call.spec.name,
                     _guid_cell(call.clsid), _guid_cell(iid), _result_text(applied)))
    return rows


def _string_rows(strings: Sequence[StringGuid], markdown: bool) -> List[Tuple[str, ...]]:
    rows = []
    for item in strings:
        name = ", ".join(info.symbol for info in item.names) if item.names else "(unknown)"
        text = item.text if len(item.text) <= 80 else item.text[:77] + "..."
        rows.append((_address(item.address, markdown), str(item.guid), name, text, item.outcome))
    return rows


def _nonzero(counts: Optional[Mapping[str, int]]) -> Dict[str, int]:
    return {key: value for key, value in (counts or {}).items() if value}


def results_markdown(title: str, *, context: Sequence[str] = (), annotations: Sequence[AnnotationLike] = (),
                     calls: Sequence[AppliedCall] = (), candidates: Sequence[Tuple[int, GUID]] = (),
                     counts: Optional[Mapping[str, int]] = None, strings: Sequence[StringGuid] = (),
                     notes: Sequence[str] = (), preview: bool = False,
                     no_calls_reason: str = "") -> str:
    """The run report.  ``counts`` with value 0 are left out; ``preview`` says that nothing was changed."""
    lines = [f"# {_cell(title)}", ""]
    if preview:
        lines += ["**Preview: nothing was changed.** The tables show what a run would do.", ""]
    lines += [f"- {_cell(line)}" for line in context]
    if context:
        lines.append("")
    changed = _nonzero(counts)
    if counts is not None and not preview:
        lines += ["## Changes", ""]
        lines += (_table(("What", "Count"), [(k, v) for k, v in changed.items()]) if changed
                  else ["No changes were made."]) + [""]
    if notes:
        lines += ["## Notes", ""] + [f"- {_cell(note)}" for note in notes] + [""]
    lines += [f"## GUIDs ({len(annotations)})", ""]
    if annotations:
        lines += _table(("Address", "GUID", "Name", "Kind", "Found by", "Other names", "Result"),
                        _annotation_rows(annotations, True))
    else:
        lines.append("No known GUIDs were found.")
    lines += ["", f"## COM calls ({len(calls)})", ""]
    if calls:
        lines += _table(("Address", "Function", "API", "CLSID", "IID / LIBID / SID", "Result"),
                        _call_rows(calls, True))
    else:
        lines.append(_cell(no_calls_reason) if no_calls_reason else "No calls of the supported COM APIs were found.")
    if strings:
        lines += ["", f"## GUIDs in strings ({len(strings)})", ""]
        lines += _table(("Address", "GUID", "Name", "String", "Result"), _string_rows(strings, True))
    if candidates:
        lines += ["", f"## Unknown GUID-like values ({len(candidates)})", "",
                  "Structurally plausible GUIDs that are not in the database (heuristic; may be false positives).",
                  ""]
        lines += _table(("Address", "GUID", "Version"),
                        [(_address(address, True), str(guid), guid.version) for address, guid in candidates])
    return "\n".join(lines) + "\n"


def results_plaintext(title: str, *, context: Sequence[str] = (), annotations: Sequence[AnnotationLike] = (),
                      calls: Sequence[AppliedCall] = (), candidates: Sequence[Tuple[int, GUID]] = (),
                      counts: Optional[Mapping[str, int]] = None, strings: Sequence[StringGuid] = (),
                      notes: Sequence[str] = (), preview: bool = False, no_calls_reason: str = "") -> str:
    lines = [title, "=" * len(title)]
    if preview:
        lines.append("Preview: nothing was changed.")
    lines += list(context)
    changed = _nonzero(counts)
    if counts is not None and not preview:
        lines.append("")
        lines += [f"{key}: {value}" for key, value in changed.items()] if changed else ["No changes were made."]
    if notes:
        lines += ["", "Notes:"] + [f"  {note}" for note in notes]
    lines += ["", f"GUIDs ({len(annotations)}):"]
    for row in _annotation_rows(annotations, False)[:MAX_REPORT_ROWS]:
        lines.append("  " + "  ".join(c for c in row if c))
    lines += _plaintext_more(len(annotations))
    lines += ["", f"COM calls ({len(calls)}):"]
    if not calls and no_calls_reason:
        lines.append(f"  {no_calls_reason}")
    for row in _call_rows(calls, False)[:MAX_REPORT_ROWS]:
        lines.append("  " + "  ".join(c for c in row if c))
    lines += _plaintext_more(len(calls))
    if strings:
        lines += ["", f"GUIDs in strings ({len(strings)}):"]
        for row in _string_rows(strings, False)[:MAX_REPORT_ROWS]:
            lines.append("  " + "  ".join(c for c in row if c))
        lines += _plaintext_more(len(strings))
    if candidates:
        lines += ["", f"Unknown GUID-like values ({len(candidates)}):"]
        for address, guid in list(candidates)[:MAX_REPORT_ROWS]:
            lines.append(f"  0x{address:x}  {guid}  version {guid.version}")
        lines += _plaintext_more(len(candidates))
    return "\n".join(lines) + "\n"


def _plaintext_more(total: int) -> List[str]:
    """The line that tells a plain-text reader how many rows a capped section left out (none when nothing was)."""
    if total <= MAX_REPORT_ROWS:
        return []
    return [f"  ... {total - MAX_REPORT_ROWS} more rows not shown (showing the first {MAX_REPORT_ROWS})"]


def _occurrence_cell(addresses: Sequence[int]) -> object:
    if not addresses:
        return ""
    shown = ", ".join(address_link(a) for a in addresses[:MAX_LINKED_OCCURRENCES])
    more = len(addresses) - MAX_LINKED_OCCURRENCES
    return _Raw(shown + (f" and {more} more" if more > 0 else ""))


def search_markdown(query: str, results: Sequence[Tuple[GUID, GUIDInfo]], database: GUIDDatabase, *,
                    total: Optional[int] = None, property_keys: Sequence[Tuple[GUID, int, str]] = (),
                    occurrences: Optional[Mapping[GUID, Sequence[int]]] = None) -> str:
    """Search results; ``total`` is the number of matches before the limit, ``occurrences`` the addresses at
    which each GUID occurs in the current view (adds an "In this view" column, and for a valid GUID that is not
    in the database tells where it occurs)."""
    total = len(results) if total is None else total
    lines = [f"# GUID database search: {_cell(query)}", ""]
    if total > len(results):
        summary = f"First {len(results)} of {total} results in {len(database)} GUIDs; refine the query to see the rest"
    else:
        summary = f"{len(results)} result(s) in {len(database)} GUIDs"
    lines += [f"{summary} ({_cell(database.source or 'no source')}).", ""]
    if not results:
        try:
            guid = GUID.from_string(query)
        except ValueError:
            lines += ["No name contains this text. Search for a GUID ({8-4-4-4-12}, 8-4-4-4-12 or 32 hex digits) "
                      "or a part of a name such as Locator or IID_IShell.", ""]
        else:
            lines += [f"{guid} is a valid GUID, but it is not in the database.", ""]
            if occurrences is not None and guid.is_null:
                lines += ["The all-zero GUID (GUID_NULL) is not searched for in the view.", ""]
            elif occurrences is not None:
                addresses = list(occurrences.get(guid, ()))
                lines += [f"In this view: {_occurrence_cell(addresses)}." if addresses else
                          "Its 16-byte form does not occur in this view.", ""]
    if results:
        header: Tuple[str, ...] = ("GUID", "Name", "Kind")
        rows: List[Tuple[object, ...]] = [(str(guid), info.symbol, info.kind) for guid, info in results]
        if occurrences is not None:
            header += ("In this view",)
            rows = [row + (_occurrence_cell(occurrences.get(guid, ())),) for row, (guid, _info) in zip(rows, results)]
        lines += _table(header, rows)
    if property_keys:
        lines += ["", f"## Property keys ({len(property_keys)})", ""]
        lines += _table(("Format ID", "Property ID", "Name"),
                        [(str(fmtid), pid, name) for fmtid, pid, name in property_keys])
    return "\n".join(lines) + "\n"


def database_markdown(database: GUIDDatabase, extra_sources: Sequence[str] = (),
                      skipped: Sequence[Tuple[str, str]] = (), details: Sequence[str] = ()) -> str:
    """Database summary: sources, sizes, configured files that were skipped (path, reason) and ``details``."""
    counts = database.kind_counts()
    lines = ["# GUID database", "", f"- Source: {_cell(database.source or 'none')}"]
    lines += [f"- Extra file: {_cell(path)}" for path in extra_sources]
    lines += [f"- Extra file skipped: {_cell(path)} ({_cell(reason)})" for path, reason in skipped]
    lines += [f"- GUIDs: {len(database)}", f"- Names: {database.entry_count}",
              f"- Property keys: {database.property_key_count}", f"- ProgIDs: {database.progid_count}"]
    lines += [f"- {_cell(detail)}" for detail in details]
    lines.append("")
    lines += _table(("Kind", "Names"), [(kind, count) for kind, count in counts.items()])
    return "\n".join(lines) + "\n"
