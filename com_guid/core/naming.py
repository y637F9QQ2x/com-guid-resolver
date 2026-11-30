"""Symbol names, variable names and comments that the plugin writes, and how they are planned."""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .comcalls import KIND_COMPARE, ROLE_SID, ComCall, GuidArg
from .database import (KIND_CLSID, KIND_GUID, KIND_IID, KIND_LIBID, PROPERTY_KEY_SIZE, GUIDInfo, GuidMatch,
                       is_valid_name)
from .guid import GUID, GUID_SIZE

__all__ = [
    "COMMENT_PREFIX",
    "GuidAnnotation",
    "MAX_VARIABLE_NAME",
    "OutputResult",
    "ROLE_PKEY",
    "call_comment",
    "guid_comment",
    "guid_symbol",
    "guid_type_for_role",
    "local_guid_name",
    "merge_comment",
    "plan_guid_annotations",
    "string_comment",
    "strip_comment",
    "unique_name",
    "variable_name",
]

COMMENT_PREFIX = "[com-guid]"
MAX_VARIABLE_NAME = 64
MAX_TEXT_IN_COMMENT = 96
ROLE_PKEY = "PKEY"
_ROLE_RANK = MappingProxyType({KIND_CLSID: 0, KIND_IID: 1, KIND_LIBID: 2, ROLE_SID: 3, KIND_GUID: 4})
_NOT_IDENTIFIER = re.compile(r"[^A-Za-z0-9_]+")


def guid_symbol(guid: GUID, info: Optional[GUIDInfo], role: str) -> str:
    """``IID_IWbemLocator`` for a known GUID, ``<role>_<GUID digits>`` otherwise."""
    if info is not None:
        return info.symbol
    return f"{role}_{guid.to_identifier()}"


def guid_type_for_role(role: str) -> str:
    """The data type for a GUID annotated in ``role``: ``IID``, ``CLSID``, ``PROPERTYKEY`` or ``GUID``."""
    return {KIND_IID: "IID", KIND_CLSID: "CLSID", ROLE_PKEY: "PROPERTYKEY"}.get(role, "GUID")


def unique_name(name: str, address: int, owner: Optional[int]) -> str:
    """``name`` unless another address (``owner``) already uses it; then ``name_<address hex>``."""
    if owner is None or owner == address:
        return name
    return f"{name}_{address:x}"


def variable_name(interface: str) -> str:
    """Variable name for a pointer to ``interface``: ``IWbemLocator`` -> ``pWbemLocator``."""
    if not is_valid_name(interface):
        return "pInterface"
    stem = interface[1:] if len(interface) > 1 and interface[0] == "I" and interface[1].isupper() else interface
    stem = stem[0].upper() + stem[1:]
    return ("p" + stem)[:MAX_VARIABLE_NAME]


def local_guid_name(arg: GuidArg) -> str:
    """Name for a stack variable that holds a GUID argument.

    ``clsid_WbemLocator`` / ``iid_IWbemLocator`` for known GUIDs, ``clsid_WScript_Shell`` for a CLSID that a
    ProgID names, ``iid_NULL`` for the all-zero GUID, ``clsid_<digits>`` otherwise.
    """
    prefix = arg.role.lower()
    if arg.is_null:
        stem = "NULL"
    elif arg.info is not None:
        stem = arg.info.name
        if stem.upper().startswith(arg.role + "_"):  # SID_STopLevelBrowser -> sid_STopLevelBrowser
            stem = stem[len(arg.role) + 1:]
    elif arg.progid is not None:
        stem = _NOT_IDENTIFIER.sub("_", arg.progid).strip("_") or "progid"
    elif arg.guid is not None:
        stem = arg.guid.to_identifier()
    else:
        stem = "unknown"
    return f"{prefix}_{stem}"[:MAX_VARIABLE_NAME]


def guid_comment(guid: GUID, names: Sequence[GUIDInfo], property_key: Optional[Tuple[int, str]] = None) -> str:
    """``[com-guid] {GUID} IID_X (also CLSID_Y)``; a property key: ``[com-guid] PKEY_Title = {fmtid}, 2``."""
    if property_key is not None:
        text = f"{COMMENT_PREFIX} {property_key[1]} = {guid}, {property_key[0]}"
        others = [info.symbol for info in names if info.symbol != property_key[1]]
        return text + (f" (format ID {', '.join(others[:4])})" if others else "")
    text = f"{COMMENT_PREFIX} {guid}"
    if names:
        text += f" {names[0].symbol}"
        if len(names) > 1:
            text += " (also " + ", ".join(info.symbol for info in names[1:5]) + (", ..." if len(names) > 5 else "") + ")"
    return text


def string_comment(names: Sequence[str]) -> str:
    """``[com-guid] CLSID_CMSTPLUA in string`` for a string that contains known GUIDs."""
    return f"{COMMENT_PREFIX} {', '.join(names)} in string"


@dataclass(frozen=True)
class OutputResult:
    """What happened to one out-pointer of a call: its interface, the type given (``typed_as``, with
    ``source`` ``view``/``known``/``fallback``), the variable name and a note."""

    index: int
    interface: Optional[str] = None
    typed_as: Optional[str] = None
    source: str = "none"
    variable: Optional[str] = None
    note: str = ""
    label: str = ""


def _quoted(text: str) -> str:
    text = " ".join(text.split())
    return '"' + (text if len(text) <= MAX_TEXT_IN_COMMENT else text[:MAX_TEXT_IN_COMMENT - 3] + "...") + '"'


def _argument_text(arg: GuidArg) -> str:
    if arg.progid is not None:
        name = arg.info.symbol if arg.info is not None else ("CLSID unknown" if arg.guid is None else str(arg.guid))
        return f"ProgID {_quoted(arg.progid)} = {name}"
    if arg.text is not None:
        if arg.guid is None:
            return f"{_quoted(arg.text)} (no GUID in it)"
        name = (arg.info.symbol if arg.info is not None else f"{arg.role}_NULL" if arg.is_null
                else f"{arg.role} {arg.guid} (unknown)")
        return f"{_quoted(arg.text)} = {name}"
    if arg.guid is None:
        return f"{arg.role} ?"
    if arg.is_null:
        return f"{arg.role}_NULL"  # IDispatch::Invoke(IID_NULL, ...): the documented "reserved" value
    if arg.info is None:
        return f"{arg.role} {arg.guid} (unknown)"
    return arg.info.symbol


def _result_text(result: OutputResult) -> str:
    if result.typed_as:
        if result.source == "fallback" and result.interface and result.interface != result.typed_as:
            return f"{result.interface} (typed as {result.typed_as}*)"
        return f"{result.typed_as}*"
    name = result.interface or "?"
    return f"{name} (not typed: {result.note})" if result.note else name


def call_comment(call: ComCall, type_name: Optional[str] = None, *,
                 outputs: Optional[Sequence[OutputResult]] = None) -> str:
    """``[com-guid] CoCreateInstance(CLSID_WbemLocator, IID_IWbemLocator) -> IWbemLocator*``.

    Without ``outputs`` the arrow names ``type_name*`` when the out-pointer
    was typed, else the interface.  With ``outputs`` each out-pointer is
    described: ``IShellLinkW (typed as IUnknown*)`` for the IUnknown
    fallback, ``IFoo (not typed: <reason>)`` when nothing was typed, and
    ``param: ...`` labels when there are several.
    """
    if call.spec.kind == KIND_COMPARE:
        arg = call.guids[0] if call.guids else None
        what = _argument_text(arg) if arg is not None else "?"
        return f"{COMMENT_PREFIX} {call.spec.name} == {what}"
    parts = [_argument_text(arg) for arg in call.guids]
    api = call.spec.name
    text = f"{COMMENT_PREFIX} {api}({', '.join(parts)})"
    if outputs:
        described = [_result_text(result) for result in outputs]
        if len(outputs) == 1:
            text += f" -> {described[0]}"
        else:
            text += " -> " + ", ".join(f"{r.label or f'arg {r.index}'}: {d}" for r, d in zip(outputs, described))
    elif type_name:
        text += f" -> {type_name}*"
    elif call.interface:
        text += f" -> {call.interface}"
    if call.multi_qi:
        names = [g.info.name if g.info is not None and g.info.kind == KIND_IID else (g.symbol or "IID ?")
                 for g in call.multi_qi]
        text += f" -> MULTI_QI[{len(call.multi_qi)}]: {', '.join(names)}"
    if call.produced is not None and call.produced.resolved:
        produced = call.produced
        text += f" -> {produced.info.symbol if produced.info is not None else (produced.symbol or '?')}"
    if call.spec.wraps:
        text += f" (wraps {call.spec.wraps})"
    return text


def merge_comment(existing: Optional[str], line: str) -> str:
    """Replace earlier plugin lines in ``existing`` by ``line``; other comment text is kept."""
    kept = [entry for entry in (existing or "").splitlines() if not entry.startswith(COMMENT_PREFIX)]
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept + [line]) if kept else line


def strip_comment(existing: Optional[str]) -> str:
    """``existing`` without the plugin's lines."""
    kept = [entry for entry in (existing or "").splitlines() if not entry.startswith(COMMENT_PREFIX)]
    return "\n".join(kept).strip("\n")


@dataclass(frozen=True)
class GuidAnnotation:
    """A GUID in the view that gets a type and a symbol.

    ``role`` is the kind used for the data type (IID, CLSID, LIBID, SID,
    GUID, or PKEY for a 20-byte ``PROPERTYKEY``); ``known`` tells whether the
    name comes from the database; ``sources`` is ``scan`` (found by the
    database scan) and/or ``call`` (an argument of a COM call).
    """

    address: int
    guid: GUID
    role: str
    symbol: str
    known: bool
    names: Tuple[GUIDInfo, ...] = ()
    sources: Tuple[str, ...] = ()
    property_key: Optional[Tuple[int, str]] = None

    @property
    def size(self) -> int:
        return PROPERTY_KEY_SIZE if self.property_key is not None else GUID_SIZE

    @property
    def type_name(self) -> str:
        return guid_type_for_role(self.role)


def _with_source(annotation: GuidAnnotation, source: str) -> GuidAnnotation:
    if source in annotation.sources:
        return annotation
    return GuidAnnotation(annotation.address, annotation.guid, annotation.role, annotation.symbol, annotation.known,
                          annotation.names, annotation.sources + (source,), annotation.property_key)


def _from_match(match: GuidMatch) -> GuidAnnotation:
    if match.property_key is not None:
        return GuidAnnotation(match.address, match.guid, ROLE_PKEY, match.property_key[1], True, match.names,
                              ("scan",), match.property_key)
    return GuidAnnotation(match.address, match.guid, match.info.kind, match.info.symbol, True, match.names,
                          ("scan",))


def plan_guid_annotations(matches: Iterable[GuidMatch], calls: Iterable[ComCall], *,
                          name_unknown: bool = True) -> List[GuidAnnotation]:
    """Merge database matches and the GUID arguments of resolved calls, one annotation per address.

    A call argument with a database name for its role renames a match whose
    primary name has another kind (``LoadRegTypeLib`` gets the LIBID name of a
    GUID that is also an IID).  Unknown GUIDs that calls point at are named
    ``<role>_<digits>`` when ``name_unknown`` is true.  When calls disagree on
    the role of a GUID, the first call (in address order) decides.  A matched
    property key keeps its ``PKEY_*`` name.
    """
    planned: Dict[int, GuidAnnotation] = {}
    for match in matches:
        planned[match.address] = _from_match(match)
    ordered_calls = sorted(calls, key=lambda c: (c.site.address, c.spec.name))
    for call in ordered_calls:
        for arg in sorted(call.resolved_guids(), key=lambda a: (_ROLE_RANK.get(a.role, 9), a.index)):
            address, guid = arg.address, arg.guid  # resolved_guids() only yields arguments with both
            current = planned.get(address)
            if current is not None and current.guid != guid:
                continue  # a different GUID was read at this address; keep the first result
            if current is not None and current.property_key is not None:
                planned[address] = _with_source(current, "call")
                continue
            sources = tuple(s for s in (current.sources if current else ()) if s != "call") + ("call",)
            if arg.info is not None:
                if current is None or not current.known:
                    planned[address] = GuidAnnotation(address, guid, arg.role, arg.info.symbol, True, (arg.info,),
                                                      sources)
                elif current.role != arg.role and "call" not in current.sources:
                    reordered = (arg.info,) + tuple(n for n in current.names if n != arg.info)
                    planned[address] = GuidAnnotation(address, guid, arg.role, arg.info.symbol, True, reordered,
                                                      sources)
                else:
                    planned[address] = _with_source(current, "call")
            elif current is None:
                if name_unknown:
                    planned[address] = GuidAnnotation(address, guid, arg.role, guid_symbol(guid, None, arg.role),
                                                      False, (), sources)
            else:
                planned[address] = _with_source(current, "call")
    return [planned[address] for address in sorted(planned)]
