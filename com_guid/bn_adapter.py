"""Binary Ninja glue: views and IL -> core inputs; core results -> types, symbols, variables, comments and tags.

Everything that touches the Binary Ninja API lives here.  The decisions
(which GUID is which, which argument is the out-pointer, which name and type
to use) are made by :mod:`.core`.

MLIL is read without SSA: the value of a variable at an instruction is its
definition earlier in the same basic block, or its only definition in the
function.  That follows register copies (``rax = [rcx]; call [rax + 0x18]``)
without being fooled by registers that are reused for other values.
"""

from __future__ import annotations

import functools
import html
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core.comcalls import (API_SPECS, ARG_ADDRESS_OF, ARG_CONST, ARG_FIELD, ARG_PARAM, ARG_RESULT, KIND_COMPARE,
                            KIND_METHOD, MAX_API_NAME, MAX_ARGS, MAX_MULTI_QI, QUERY_INTERFACE, TYPE_SOURCE_FALLBACK,
                            TYPE_SOURCE_KNOWN, TYPE_SOURCE_NONE, TYPE_SOURCE_VIEW, ApiSpec, Arg, CallSite, ComCall,
                            GuidArg, choose_interface_type, choose_variable_interface, derive_wrapper_spec,
                            method_spec, normalize_api_name, resolve_call, unique_calls)
from .core.database import (KIND_CLSID, KIND_GUID, KIND_IID, PROPERTY_KEY_SIZE, GUIDDatabase, GUIDInfo, GuidMatch,
                            parse_symbol)
from .core.errors import ParseError
from .core.guid import GUID, GUID_SIZE, iter_guids, plausible_guid_bytes
from .core.naming import (COMMENT_PREFIX, ROLE_PKEY, GuidAnnotation, OutputResult, call_comment, guid_comment,
                          guid_symbol, guid_type_for_role, local_guid_name, merge_comment, plan_guid_annotations,
                          string_comment, strip_comment, unique_name, variable_name)
from .core.report import AnnotationResult, AppliedCall, StringGuid
from .core.textguid import MAX_GUIDS_PER_TEXT, decode_c_string, guids_in_text
from .core.vtable import COMMON_INTERFACES, FALLBACK_TYPES, KNOWN_VTABLES, TypeBundle, build_type_bundle, \
    fallback_bundle

__all__ = [
    "ApplySummary",
    "CHUNK_SIZE",
    "DefineResult",
    "FoundCall",
    "LOGGER_NAME",
    "ORIGINS_KEY",
    "RemovalSummary",
    "RunOptions",
    "RunResult",
    "STATE_KEY",
    "SYMBOLS_KEY",
    "ScanRegion",
    "TAG_TYPE",
    "TypeManager",
    "VARIABLES_KEY",
    "apply_calls",
    "apply_guid_annotations",
    "ask_choice",
    "ask_text",
    "ask_yes_no",
    "call_sites",
    "candidate_functions",
    "define_guid_at",
    "define_interfaces",
    "define_known_interfaces",
    "describe_guid",
    "find_candidates",
    "find_guid_occurrences",
    "find_known_guids",
    "find_string_guids",
    "functions_containing",
    "identify_at",
    "import_targets",
    "iter_regions",
    "log",
    "merge_ranges",
    "read_guid",
    "read_text",
    "remove_annotations",
    "resolve_calls",
    "run",
    "show_message",
    "show_report",
    "ui_enabled",
    "view_ranges",
]

LOGGER_NAME = "COM GUID Resolver"
SETTINGS_GROUP = "com_guid"  # the plugin's settings group (named like the package, but a separate name)
# Per-view state: one versioned document under STATE_KEY (see _load_state).  Earlier versions of the plugin kept
# three plain maps under the legacy keys below; they are read as state version 0 and replaced on the next store.
STATE_KEY = f"{SETTINGS_GROUP}.state"  # "<settings group>.state"; the package name is never hard-coded
STATE_FORMAT = "com-guid-state"
STATE_VERSION = 1
SYMBOLS_KEY = "com_guid_resolver.symbols"
VARIABLES_KEY = "com_guid_resolver.variables"
ORIGINS_KEY = "com_guid_resolver.origins"  # what produced each annotation (see _Provenance)
_LEGACY_KEYS = (SYMBOLS_KEY, VARIABLES_KEY, ORIGINS_KEY)
TAG_TYPE = "COM call"
TAG_ICON = "\U0001F50C"  # electric plug
CHUNK_SIZE = 8 * 1024 * 1024
MAX_FUNCTIONS = 20_000
MAX_CALL_SITES = 50_000
MAX_MATCHES = 200_000
MAX_CANDIDATES = 2_000
MAX_CANDIDATE_LOOKUPS = 100_000  # reference checks of GUID-like values per run (each is up to two API calls)
MAX_STRINGS = 500_000
MAX_STRING_GUIDS = 5_000
MAX_PASSES = 8  # fixed-point passes over one function (method calls on interfaces found in earlier passes)
MAX_DEPTH = 8  # definitions followed for one value
MAX_SCAN_INSTRUCTIONS = 4_000  # instructions read to reconstruct one stack GUID
MAX_THUNK_DEPTH = 4
MAX_WRAPPER_LEVELS = 2
MAX_GLOBAL_ROUNDS = 2  # re-analyses of functions that call methods on globals typed in other functions
CANCEL_POLL = 64
_IMPORT_SYMBOL_TYPES = ("ImportAddressSymbol", "ImportedFunctionSymbol", "ExternalSymbol", "ImportedDataSymbol")
_CALL_OPERATIONS = ("MLIL_CALL", "MLIL_TAILCALL", "MLIL_CALL_UNTYPED", "MLIL_TAILCALL_UNTYPED")
_CONSTANT_OPERATIONS = ("MLIL_CONST", "MLIL_CONST_PTR", "MLIL_IMPORT", "MLIL_EXTERN_PTR")
_VAR_OPERATIONS = ("MLIL_VAR", "MLIL_VAR_SSA", "MLIL_VAR_ALIASED")
_LOAD_OPERATIONS = ("MLIL_LOAD", "MLIL_LOAD_SSA")
_LOAD_STRUCT_OPERATIONS = ("MLIL_LOAD_STRUCT", "MLIL_LOAD_STRUCT_SSA")
_SET_OPERATIONS = ("MLIL_SET_VAR", "MLIL_SET_VAR_FIELD")
_COMPARE_OPERATIONS = ("MLIL_CMP_E", "MLIL_CMP_NE")
_CONSTANT_VALUE_TYPES = ("ConstantValue", "ConstantPointerValue", "ImportedAddressValue", "ExternalPointerValue")
_RESOLVER_APIS = ("GetProcAddress",)
_COPY_FUNCTIONS = frozenset({"memcpy", "memmove", "RtlCopyMemory", "RtlMoveMemory", "__builtin_memcpy",
                             "__builtin_memmove", "_memcpy", "_memmove"})
_POINTER_TYPE = re.compile(r"\s*(?:(?:struct|union|const)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*(?:const\s*)?\*\s*$")


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def _rich_text(text: str) -> str:
    """``text`` for a message box, which renders simple HTML: names from the binary (``CComPtr<IUnknown>``)
    are shown literally and line breaks are kept."""
    return "<p>" + html.escape(str(text), quote=False).replace("\n", "<br>") + "</p>"


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    icon = (bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.WarningIcon if warning
            else bn.MessageBoxIcon.InformationIcon)
    bn.show_message_box(title, _rich_text(text), bn.MessageBoxButtonSet.OKButtonSet, icon)


def ask_yes_no(title: str, text: str) -> bool:
    """A Yes/No question; anything but an explicit Yes counts as No."""
    answer = bn.show_message_box(title, _rich_text(text), bn.MessageBoxButtonSet.YesNoButtonSet,
                                 bn.MessageBoxIcon.QuestionIcon)
    return answer == bn.MessageBoxButtonResult.YesButton


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


def _text(value: object) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    text = str(value).strip()
    return text or None


def ask_text(prompt: str, title: str) -> Optional[str]:
    return _text(bn.get_text_line_input(prompt, title))


def ask_choice(prompt: str, title: str, choices: Sequence[str]) -> Optional[int]:
    answer = bn.get_choice_input(prompt, title, list(choices))
    return answer if isinstance(answer, int) and not isinstance(answer, bool) and 0 <= answer < len(choices) else None


# --------------------------------------------------------------------------- small helpers


class _Cancelled(Exception):
    """Raised inside the undo transaction so that Binary Ninja reverts a cancelled apply phase."""


@functools.lru_cache(maxsize=None)
def _enum_members(enum_name: str, names: Tuple[str, ...]) -> frozenset:
    """The members ``names`` of the Binary Ninja enum ``enum_name`` that this API version has."""
    enum = getattr(bn, enum_name, None)
    return frozenset(member for member in (getattr(enum, name, None) for name in names) if member is not None)


def _ops(*names: str) -> frozenset:
    return _enum_members("MediumLevelILOperation", tuple(names))


def _mlil(name: str) -> object:
    return getattr(getattr(bn, "MediumLevelILOperation", None), name, None)


def _operation(instr) -> object:
    return getattr(instr, "operation", None)


def _is(instr, names: Tuple[str, ...]) -> bool:
    operation = _operation(instr)
    return operation is not None and operation in _ops(*names)


def _int(value: object) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _arch_name(bv) -> Optional[str]:
    return getattr(getattr(bv, "arch", None), "name", None)


def _pointer_size(bv) -> int:
    size = getattr(getattr(bv, "arch", None), "address_size", None)
    return size if isinstance(size, int) and not isinstance(size, bool) and size in (2, 4, 8) else 8


def _pointer_mask(bv) -> int:
    size = getattr(getattr(bv, "arch", None), "address_size", None)
    if not isinstance(size, int) or not 1 <= size <= 8:
        size = 8
    return (1 << (8 * size)) - 1


def _metadata(bv, key: str) -> Dict[str, str]:
    query = getattr(bv, "query_metadata", None)
    if not callable(query):
        return {}
    try:
        value = query(key)
    except Exception:  # KeyError when absent; never fail a run over bookkeeping
        return {}
    if not isinstance(value, dict):
        return {}
    return {str(k): str(v) for k, v in value.items()}


def _store_metadata(bv, key: str, value: Mapping[str, object]) -> bool:
    """Store ``value`` under ``key``; False when the view has no metadata store or refused it."""
    store = getattr(bv, "store_metadata", None)
    if callable(store):
        try:
            store(key, dict(value))
            return True
        except Exception as exc:
            log("debug", f"could not store {key}: {exc}")
    return False


def _remove_metadata(bv, key: str) -> None:
    remove = getattr(bv, "remove_metadata", None)
    if callable(remove):
        try:
            remove(key)
        except Exception:
            pass


@dataclass
class _State:
    """What the plugin wrote in a view: ``symbols`` (address -> symbol), ``variables`` (function:variable ->
    name), ``origins`` (annotation -> what produced it) and ``data_vars`` (address -> type text the plugin
    gave a data variable it defined itself).  A state that is not ``writable`` came from a newer or unknown
    format: it is empty, so nothing is treated as the plugin's, and it is never stored over."""

    symbols: Dict[str, str] = field(default_factory=dict)
    variables: Dict[str, str] = field(default_factory=dict)
    origins: Dict[str, str] = field(default_factory=dict)
    writable: bool = True
    data_vars: Dict[str, str] = field(default_factory=dict)


def _string_map(value: object) -> Dict[str, str]:
    """The ``str -> str`` members of a stored map (anything else counts as missing)."""
    if not isinstance(value, dict):
        return {}
    return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)}


def _load_state(bv) -> _State:
    """The per-view state: ``STATE_KEY`` (version 1), else the legacy keys (version 0), tolerant of corrupt data.

    An unknown format, a newer version or a malformed value under ``STATE_KEY`` is reported and read as a
    read-only empty state, so that a run neither overwrites it nor removes annotations it lists.
    """
    query = getattr(bv, "query_metadata", None)
    value: object = None
    present = False
    if callable(query):
        try:
            value = query(STATE_KEY)
            present = True
        except Exception:  # KeyError when absent; never fail a run over bookkeeping
            present = False
    if not present:
        symbols = _metadata(bv, SYMBOLS_KEY)
        return _State(symbols, _metadata(bv, VARIABLES_KEY), _metadata(bv, ORIGINS_KEY),
                      data_vars=_legacy_data_vars(bv, symbols))
    if isinstance(value, dict) and value.get("format") == STATE_FORMAT and type(value.get("version")) is int \
            and value.get("version") == STATE_VERSION:
        symbols = _string_map(value.get("symbols"))
        data_vars = _string_map(value.get("data_vars")) if "data_vars" in value else _legacy_data_vars(bv, symbols)
        return _State(symbols, _string_map(value.get("variables")), _string_map(value.get("origins")),
                      data_vars=data_vars)
    version = value.get("version") if isinstance(value, dict) else None
    log("warn", f"the view's {STATE_KEY} metadata (version {version!r}) is not in a format this version of the "
                "plugin understands; it is kept unchanged, and the annotations it lists are treated as not created "
                "by the plugin")
    return _State(writable=False)


def _legacy_data_vars(bv, symbols: Mapping[str, str]) -> Dict[str, str]:
    """For a state stored before data variables were recorded: the user data variables at the plugin's symbols
    whose type is one the plugin assigns to a data variable of that name (:func:`_assigned_type`).  Any other
    type is the user's choice, so that data variable is not the plugin's."""
    found: Dict[str, str] = {}
    for key, name in symbols.items():
        if not _is_hex(key):
            continue
        address = int(key, 16)
        try:
            existing = bv.get_data_var_at(address) if _symbol_name_at(bv, address) == name else None
            text = None if existing is None or getattr(existing, "auto_discovered", True) else str(existing.type)
        except Exception:
            text = None
        if text is not None and _assigned_type(name, address, text):
            found[key] = text
    return found


_TAG_KEYWORD = re.compile(r"\b(?:struct|class|union)\s+")


def _type_text(text: str) -> str:
    """``text`` without the ``struct``/``class``/``union`` keywords and spaces: Binary Ninja prints a pointer to
    an interface the plugin declared as ``struct IWbemLocator`` as ``struct IWbemLocator*``, which this makes
    ``IWbemLocator*``, the text the plugin parsed."""
    return _TAG_KEYWORD.sub("", text).replace(" ", "")


def _assigned_type(name: str, address: int, text: str) -> bool:
    """True when ``text`` is a type the plugin assigns to a data variable it names ``name``: the GUID type of the
    role in ``<ROLE>_...`` (or ``GUID`` when the view lacks it), or for a global ``g_<variable>`` a pointer to
    the interface the name was made from (or the ``IUnknown`` fallback), with or without the ``struct`` keyword
    Binary Ninja prints.  Without a record this cannot tell a user variable that happens to have that type (any
    GUID-typed one, as every role allows ``GUID``) from the plugin's; such a variable is treated as the plugin's."""
    suffix = f"_{address:x}"
    stem = name[:-len(suffix)] if name.endswith(suffix) else name
    text = _type_text(text)
    if stem.startswith("g_"):
        return text.endswith("*") and (text == "IUnknown*" or f"g_{variable_name(text[:-1])}" == stem)
    role, sep, _rest = stem.partition("_")
    return bool(sep) and text in (guid_type_for_role(role), "GUID")


def _store_state(bv, state: _State) -> None:
    """Store ``state`` under ``STATE_KEY`` (version 1) and drop the legacy keys; nothing for a read-only state."""
    if not state.writable:
        return
    document = {"format": STATE_FORMAT, "version": STATE_VERSION, "symbols": dict(state.symbols),
                "variables": dict(state.variables), "origins": dict(state.origins),
                "data_vars": dict(state.data_vars)}
    if _store_metadata(bv, STATE_KEY, document):
        for key in _LEGACY_KEYS:
            _remove_metadata(bv, key)


@contextmanager
def _undo_group(bv) -> Iterator[None]:
    """One undo step; an exception inside (a cancellation) reverts every change made in it."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    state = begin() if callable(begin) else None
    try:
        yield
    except BaseException:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(state)
        raise
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(state)


# --------------------------------------------------------------------------- reading the view


@dataclass(frozen=True)
class ScanRegion:
    """Bytes read from the view; ``start`` is the address of ``data[0]``."""

    start: int
    data: bytes


def merge_ranges(ranges: Iterable[Tuple[int, int]]) -> List[Tuple[int, int]]:
    merged: List[Tuple[int, int]] = []
    for start, end in sorted((s, e) for s, e in ranges if e > s):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def view_ranges(bv, *, executable: bool = True) -> List[Tuple[int, int]]:
    """Readable segments (without executable ones unless ``executable``); the whole view without segments."""
    segments = list(getattr(bv, "segments", None) or [])
    if not segments:
        return merge_ranges([(bv.start, bv.end)])
    chosen = [(s.start, s.end) for s in segments
              if getattr(s, "readable", True) and (executable or not getattr(s, "executable", False))]
    return merge_ranges(chosen)


def iter_regions(bv, ranges: Iterable[Tuple[int, int]], *, chunk_size: int = CHUNK_SIZE,
                 overlap: int = GUID_SIZE - 1) -> Iterator[ScanRegion]:
    """Read ``ranges`` in chunks that overlap by ``overlap`` bytes.

    With an overlap of 15 bytes every 16-byte window lies completely inside
    exactly one chunk, so a scan of all chunks neither misses nor repeats a GUID.
    """
    if chunk_size <= overlap:
        raise ValueError("chunk_size must be larger than overlap")
    for start, end in ranges:
        position = start
        while position < end:
            read_start = max(start, position - overlap)
            read_end = min(end, position + chunk_size)
            data = bv.read(read_start, read_end - read_start) or b""
            yield ScanRegion(read_start, bytes(data))
            position = read_end


def _read_bytes(bv, address: int, size: int) -> Optional[bytes]:
    if not isinstance(address, int) or address < 0 or size <= 0:
        return None
    try:
        data = bv.read(address, size)
    except Exception:
        return None
    try:
        data = bytes(data) if data else b""
    except (TypeError, ValueError):  # an API returning something other than bytes
        return None
    return data if len(data) == size else None


def read_guid(bv, address: int) -> Optional[GUID]:
    """The GUID stored at ``address``; ``None`` when 16 bytes cannot be read there."""
    data = _read_bytes(bv, address, GUID_SIZE) if bv is not None else None
    if data is None:
        return None
    try:
        return GUID.from_bytes(data)
    except ParseError:
        return None


def read_text(bv, address: int, *, max_chars: int = 512) -> Optional[str]:
    """The NUL-terminated ASCII/UTF-8 or UTF-16LE string at ``address`` (``None`` when there is none)."""
    if not isinstance(address, int) or address < 0:
        return None
    try:
        data = bv.read(address, 2 * max_chars)
        data = bytes(data) if data else b""
    except Exception:
        return None
    return decode_c_string(data, max_chars=max_chars)


def _read_pointer(bv, address: int) -> Optional[int]:
    size = _pointer_size(bv)
    data = _read_bytes(bv, address, size)
    return int.from_bytes(data, "little") if data is not None else None


ProgressCallback = Optional[Callable[[str], None]]
CancelCallback = Optional[Callable[[], bool]]


def _cancelled(cancelled: CancelCallback) -> bool:
    try:
        return bool(cancelled()) if cancelled is not None else False
    except Exception:
        return False


def _progress(progress: ProgressCallback, text: str) -> None:
    if progress is not None:
        try:
            progress(text)
        except Exception:
            pass


def find_known_guids(bv, database: GUIDDatabase, *, alignment: int = 4,
                     ranges: Optional[Sequence[Tuple[int, int]]] = None, progress: ProgressCallback = None,
                     cancelled: CancelCallback = None, limit: int = MAX_MATCHES) -> List[GuidMatch]:
    """Database GUIDs (and property keys) in ``ranges`` (readable segments by default), in address order.

    Chunks overlap by 19 bytes so that the property ID after a format ID is
    always readable; a match seen in two chunks is kept once (the later chunk
    sees more bytes after it).
    """
    return _scan_known_guids(bv, database, alignment=alignment, ranges=ranges, progress=progress,
                             cancelled=cancelled, limit=limit)[0]


def _all_zero(data: bytes) -> bool:
    """True for a chunk of only zero bytes (unbacked, zero-filled memory): it holds no non-null GUID."""
    return data.count(0) == len(data)


def _scan_known_guids(bv, database: GUIDDatabase, *, alignment: int, ranges: Optional[Sequence[Tuple[int, int]]],
                      progress: ProgressCallback, cancelled: CancelCallback,
                      limit: int) -> Tuple[List[GuidMatch], bool]:
    """:func:`find_known_guids` and whether the scan stopped early (the match limit or a cancellation), so that
    a truncated scan is never taken for a complete one."""
    ranges = view_ranges(bv) if ranges is None else merge_ranges(ranges)
    total = sum(end - start for start, end in ranges) or 1
    done = 0
    truncated = False
    found: Dict[int, GuidMatch] = {}
    for region in iter_regions(bv, ranges, overlap=PROPERTY_KEY_SIZE - 1):
        if _cancelled(cancelled):
            truncated = True
            break
        _progress(progress, f"scanning {region.start:#x} ({min(done / total, 1.0):.0%})")
        done += len(region.data)
        if _all_zero(region.data):  # the null GUID is never a database entry: skip zero-filled memory fast
            continue
        for match in database.find_known(region.data, alignment=alignment, base=region.start,
                                         max_results=max(0, limit - len(found)) + 8):  # + matches seen twice
            found[match.address] = match
        if len(found) >= limit:
            log("warn", f"stopped after {limit} GUID matches")
            truncated = True
            break
    matches: List[GuidMatch] = []
    next_free = 0
    for address in sorted(found):
        if address < next_free:
            continue
        if len(matches) >= limit:
            truncated = True
            break
        matches.append(found[address])
        next_free = address + found[address].size
    return matches, truncated


def _has_references(bv, address: int) -> bool:
    for getter_name in ("get_code_refs", "get_data_refs"):
        getter = getattr(bv, getter_name, None)
        if not callable(getter):
            continue
        try:
            for _ref in getter(address):
                return True
        except Exception:
            continue
    return False


def find_candidates(bv, database: GUIDDatabase, *, alignment: int = 4, cancelled: CancelCallback = None,
                    limit: int = MAX_CANDIDATES) -> List[Tuple[int, GUID]]:
    """Structurally plausible GUIDs that the database does not know, in non-executable segments.

    Only values that something in the view references are kept; this is a
    heuristic list for the report, nothing is annotated.  Overlaps are
    resolved after the reference filter, so a plausible-looking window
    shifted against a referenced GUID cannot hide it.  Each reference check
    asks Binary Ninja up to twice, so cancellation is polled every 256 checks
    and at most :data:`MAX_CANDIDATE_LOOKUPS` checks are made.
    """
    found: List[Tuple[int, GUID]] = []
    next_free = 0
    lookups = 0
    for region in iter_regions(bv, view_ranges(bv, executable=False)):
        if _cancelled(cancelled) or len(found) >= limit:
            break
        if _all_zero(region.data):  # zero-filled memory holds no plausible GUID
            continue
        for address, guid in iter_guids(region.data, alignment=alignment, base=region.start, overlapping=True):
            if address < next_free:
                continue
            if database.lookup_bytes(guid.to_bytes()) is not None:
                continue
            lookups += 1
            if lookups % 256 == 0 and _cancelled(cancelled):
                return found
            if lookups > MAX_CANDIDATE_LOOKUPS:
                log("warn", f"stopped after {MAX_CANDIDATE_LOOKUPS} reference checks of GUID-like values")
                return found
            if _has_references(bv, address):
                found.append((address, guid))
                next_free = address + GUID_SIZE
                if len(found) >= limit:
                    break
    return found


STRING_WINDOW = CHUNK_SIZE
STRING_WINDOW_OVERLAP = 1 << 20  # a window also asks this far beyond its end, for strings that cross it


def _string_ranges(bv) -> List[Tuple[int, int]]:
    """The address ranges the view's strings can lie in (its segments, else the whole view); [] when unknown."""
    try:
        segments = list(getattr(bv, "segments", None) or [])
        if segments:
            return merge_ranges([(int(s.start), int(s.end)) for s in segments])
        return merge_ranges([(int(bv.start), int(bv.end))])
    except Exception:
        return []


def _windowed_strings(getter, ranges: Sequence[Tuple[int, int]], cancelled: CancelCallback,
                      failed: Optional[List[int]] = None) -> Iterator[object]:
    """The view's strings in address order, listed one window at a time so that Binary Ninja never builds every
    string of a large view in one call and cancellation is polled between windows.  Each string is yielded by
    the window its start lies in.  A window that cannot be listed is logged, its start appended to ``failed``,
    and the scan goes on with the next one."""
    for start, end in ranges:
        position = start
        while position < end:
            if _cancelled(cancelled):
                return
            stop = min(end, position + STRING_WINDOW)
            try:
                batch = getter(position, min(end, stop + STRING_WINDOW_OVERLAP) - position) or []
            except Exception as exc:
                log("warn", f"listing strings at {position:#x} failed, its GUID text is not scanned: {exc}")
                if failed is not None:
                    failed.append(position)
                position = stop
                continue
            for string in batch:
                try:
                    address = int(string.start)
                except Exception:
                    continue
                if position <= address < stop:
                    yield string
            position = stop


def find_string_guids(bv, database: GUIDDatabase, *, cancelled: CancelCallback = None,
                      limit: int = MAX_STRING_GUIDS) -> List[StringGuid]:
    """GUIDs written as text in the view's strings (``{8-4-4-4-12}`` or ``8-4-4-4-12``), known or not."""
    return _scan_string_guids(bv, database, cancelled=cancelled, limit=limit)[0]


def _scan_string_guids(bv, database: GUIDDatabase, *, cancelled: CancelCallback,
                       limit: int) -> Tuple[List[StringGuid], bool]:
    """:func:`find_string_guids` and whether GUID text was left out (a string list that could not be read, the
    string or GUID limits, or a string with more GUIDs than are read from one), each logged at warn level."""
    getter = getattr(bv, "get_strings", None)
    if not callable(getter):
        return [], False
    ranges = _string_ranges(bv)
    failed: List[int] = []
    if ranges:
        strings: Iterable[object] = _windowed_strings(getter, ranges, cancelled, failed)
    else:
        try:
            strings = getter() or []
        except Exception as exc:
            log("warn", f"listing strings failed, no GUID text is scanned: {exc}")
            return [], True
    found: List[StringGuid] = []
    truncated = False
    for number, string in enumerate(strings):
        if number >= MAX_STRINGS:
            log("warn", f"stopped after {MAX_STRINGS} strings; GUID text in later strings is not scanned")
            truncated = True
            break
        if len(found) >= limit:
            log("warn", f"stopped after {limit} GUIDs in strings")
            truncated = True
            break
        if number % 4096 == 0 and _cancelled(cancelled):
            break
        try:
            if int(string.length) < 32:  # too short for 8-4-4-4-12 hex digits: skip without decoding
                continue
            text = string.value
            address = int(string.start)
        except Exception:
            continue
        if not isinstance(text, str) or text.count("-") < 4:
            continue
        in_text = guids_in_text(text, limit=MAX_GUIDS_PER_TEXT + 1)  # one more tells that some were left out
        if len(in_text) > MAX_GUIDS_PER_TEXT:
            log("warn", f"the string at {address:#x} holds more than {MAX_GUIDS_PER_TEXT} GUIDs; only the first "
                        f"{MAX_GUIDS_PER_TEXT} are read")
            truncated = True
            in_text = in_text[:MAX_GUIDS_PER_TEXT]
        if len(in_text) > limit - len(found):
            log("warn", f"stopped after {limit} GUIDs in strings")
            truncated = True
            in_text = in_text[:limit - len(found)]
        for _offset, guid in in_text:
            found.append(StringGuid(address, guid, database.lookup_all(guid), text))
        if truncated and len(found) >= limit:
            break
    return found, truncated or bool(failed)


def find_guid_occurrences(bv, guids: Iterable[GUID], database: GUIDDatabase, *, alignment: int = 1,
                          limit: int = 64, progress: ProgressCallback = None, cancelled: CancelCallback = None,
                          chunk_size: int = CHUNK_SIZE) -> Dict[GUID, List[int]]:
    """Where in the view the 16-byte forms of ``guids`` occur (at most ``limit`` addresses each, in address order).

    Every readable segment is searched, at addresses that are multiples of
    ``alignment``; ``database`` is not needed to find the bytes (named or not,
    every GUID is searched).  The view is read in chunks of ``chunk_size``
    bytes that overlap by 15 bytes (a GUID's length minus one), so every
    occurrence lies wholly inside exactly one chunk: none is missed and none is
    reported twice.  Each chunk is searched with ``bytes.find``, one C call over
    at most ``chunk_size + 15`` bytes, so the scan never holds the GIL for long,
    and cancellation is polled per chunk (a cancelled search returns what it has
    found so far).
    """
    wanted = list(dict.fromkeys(g for g in guids if not g.is_null))
    found: Dict[GUID, List[int]] = {guid: [] for guid in wanted}
    needles = {guid.to_bytes(): guid for guid in wanted}
    if not needles or limit <= 0:
        return found
    ranges = view_ranges(bv)
    total = sum(end - start for start, end in ranges) or 1
    done = 0
    for region in iter_regions(bv, ranges, chunk_size=chunk_size, overlap=GUID_SIZE - 1):
        if not needles or _cancelled(cancelled):
            break
        _progress(progress, f"searching {region.start:#x} ({min(done / total, 1.0):.0%})")
        data = region.data
        for raw, guid in list(needles.items()):
            addresses = found[guid]
            position = data.find(raw)
            while position >= 0:
                address = region.start + position
                if address % alignment == 0:
                    addresses.append(address)
                    if len(addresses) >= limit:
                        del needles[raw]
                        break
                position = data.find(raw, position + 1)
        done += len(data)
    return found


# --------------------------------------------------------------------------- finding COM calls


def _symbol_names(symbol) -> Iterator[Tuple[str, Optional[str]]]:
    namespace = getattr(symbol, "namespace", None)
    module = None
    if namespace is not None:
        try:
            module = str(namespace) or None
        except Exception:
            module = None
    for attribute in ("name", "raw_name", "full_name"):
        value = getattr(symbol, attribute, None)
        if isinstance(value, str):
            yield value, module


def import_targets(bv) -> Dict[int, str]:
    """Addresses that stand for a supported API (import slots, externs, named thunks, ordinal imports) -> API."""
    targets: Dict[int, str] = {}

    def consider(symbol) -> None:
        for name, module in _symbol_names(symbol):
            api = normalize_api_name(name, module)
            if api is not None:
                address = getattr(symbol, "address", None)
                if isinstance(address, int):
                    targets.setdefault(address, api)
                return

    symbol_type = getattr(bn, "SymbolType", None)
    for type_name in _IMPORT_SYMBOL_TYPES:
        member = getattr(symbol_type, type_name, None)
        if member is None:
            continue
        try:
            for symbol in bv.get_symbols_of_type(member) or []:
                consider(symbol)
        except Exception as exc:
            log("debug", f"listing {type_name} symbols failed: {exc}")
    for api in API_SPECS:
        if api == QUERY_INTERFACE:
            continue
        try:
            for symbol in bv.get_symbols_by_name(api) or []:
                consider(symbol)
        except Exception as exc:
            log("debug", f"looking up {api} failed: {exc}")
    _add_thunks(bv, targets)
    return targets


def _add_thunks(bv, targets: Dict[int, str]) -> None:
    """Thunks (stubs that only jump on) to a target are targets too, through chains of thunks."""
    frontier = list(targets.items())
    for _depth in range(MAX_THUNK_DEPTH):
        added = []
        for address, api in frontier:
            try:
                refs = list(bv.get_code_refs(address))
            except Exception:
                continue
            for ref in refs:
                function = getattr(ref, "function", None)
                if function is not None and getattr(function, "is_thunk", False) and function.start not in targets:
                    targets[function.start] = api
                    added.append((function.start, api))
        if not added:
            return
        frontier = added


def resolver_targets(bv) -> Set[int]:
    """Addresses of ``GetProcAddress`` (imports and thunks)."""
    found: Dict[int, str] = {}
    for name in _RESOLVER_APIS:
        for candidate in (name, f"__imp_{name}", f"_{name}@8"):
            try:
                symbols = bv.get_symbols_by_name(candidate) or []
            except Exception:
                symbols = []
            for symbol in symbols:
                address = getattr(symbol, "address", None)
                if isinstance(address, int):
                    found.setdefault(address, name)
    _add_thunks(bv, found)
    return set(found)


def candidate_functions(bv, addresses: Iterable[int], *, limit: int = MAX_FUNCTIONS,
                        cancelled: CancelCallback = None) -> List[object]:
    """Functions with a code reference to any of ``addresses``, by start address (fewer when cancelled)."""
    functions: Dict[int, object] = {}
    for address in addresses:
        if _cancelled(cancelled):
            break
        try:
            refs = list(bv.get_code_refs(address))
        except Exception:
            continue
        for ref in refs:
            function = getattr(ref, "function", None)
            if function is not None and function.start not in functions:
                functions[function.start] = function
                if len(functions) >= limit:
                    log("warn", f"only the first {limit} functions are analysed")
                    return [functions[start] for start in sorted(functions)]
    return [functions[start] for start in sorted(functions)]


def _constant_of(instr) -> Optional[int]:
    """The constant an MLIL expression evaluates to (its operand, or the data-flow value), else ``None``."""
    if _operation(instr) in _ops(*_CONSTANT_OPERATIONS):
        return _int(getattr(instr, "constant", None))
    try:
        value = instr.value
    except Exception:
        return None
    if getattr(value, "type", None) in _enum_members("RegisterValueType", _CONSTANT_VALUE_TYPES):
        return _int(getattr(value, "value", None))
    return None


def _var_of(expr) -> object:
    """The variable an MLIL_VAR (or SSA form) reads."""
    if not _is(expr, _VAR_OPERATIONS):
        return None
    src = getattr(expr, "src", None)
    return getattr(src, "var", src) if src is not None and hasattr(src, "var") else src


def _is_vtable_slot0(dest) -> bool:
    """``call [[x]]``: the first slot of the vtable that ``x`` points to (shape only; see :class:`_Analysis`)."""
    operation = _operation(dest)
    if operation is None:
        return False
    base_ops = _ops("MLIL_VAR", "MLIL_VAR_FIELD", "MLIL_LOAD", "MLIL_LOAD_STRUCT")
    if operation == _mlil("MLIL_LOAD"):
        return _operation(getattr(dest, "src", None)) in base_ops
    if operation == _mlil("MLIL_LOAD_STRUCT"):
        return getattr(dest, "offset", None) == 0 and _operation(getattr(dest, "src", None)) in base_ops
    return False


def _type_name(var_type, *, vtable: bool = False) -> Optional[str]:
    """``IWbemLocator`` for a variable of type ``IWbemLocator*`` (``vtable``: ``IWbemLocatorVtbl*``)."""
    if var_type is None:
        return None
    try:
        text = str(var_type)
    except Exception:
        return None
    match = _POINTER_TYPE.fullmatch(text)
    if match is None:
        return None
    name = match.group(1)
    if vtable:
        return name[:-4] if name.endswith("Vtbl") and len(name) > 4 else None
    return name


def _expr_type(expr) -> object:
    """The type Binary Ninja gives an MLIL expression (``expr_type``), else ``None``."""
    if expr is None:
        return None
    try:
        return getattr(expr, "expr_type", None)
    except Exception:  # an expression without a type
        return None


@dataclass(frozen=True)
class _GlobalSlot:
    """A pointer-sized global that holds an interface pointer (``g_pTaskService``)."""

    address: int


@dataclass(frozen=True)
class _FieldSlot:
    """A member of the structure a variable points to (``this->m_pLocator``): ``(variable, offset)``."""

    var: object
    offset: int


def _stack_offset(var) -> Optional[int]:
    """The stack offset of a stack variable, else ``None``."""
    source = getattr(var, "source_type", None)
    stack = getattr(getattr(bn, "VariableSourceType", None), "StackVariableSourceType", None)
    if source is None or stack is None or source != stack:
        return None
    return _int(getattr(var, "storage", None))


@dataclass(frozen=True)
class FoundCall:
    site: CallSite
    function: object = field(compare=False)
    spec: Optional[ApiSpec] = field(default=None, compare=False)


class _Analysis:
    """The COM calls of one function: API calls, ``QueryInterface`` and interface methods.

    ``run`` passes over the calls until no new interface variables appear, so
    that ``CoCreateInstance -> ConnectServer -> ExecQuery -> Next`` resolves
    along the chain.  With ``cancelled``, ``run`` polls it before every call
    site and every :data:`CANCEL_POLL` instructions of a stack-value scan, and
    raises :class:`_Cancelled` once it is set.
    """

    def __init__(self, bv, function, targets: Mapping[int, str], *, specs: Mapping[str, ApiSpec] = API_SPECS,
                 resolvers: Iterable[int] = (), follow_methods: bool = True,
                 global_facts: Optional[Dict[int, str]] = None, cancelled: CancelCallback = None) -> None:
        self.bv = bv
        self.function = function
        self.targets = targets
        self.specs = specs
        self.resolvers = set(resolvers)
        self.follow_methods = follow_methods
        self.cancelled = cancelled
        self.mask = _pointer_mask(bv)
        self.pointer_size = _pointer_size(bv)
        # Interfaces held by variables, globals (_GlobalSlot) and members (_FieldSlot) in this function;
        # global_facts is shared by the functions of one run (a global set in one function is used in others).
        self.facts: Dict[object, str] = {}
        self.global_facts: Dict[int, str] = global_facts if global_facts is not None else {}
        self.pending_globals: Set[int] = set()  # globals whose interface was unknown at a method call
        self.failed: Set[int] = set()  # addresses of calls whose analysis raised
        self._defs: Dict[object, list] = {}
        # Stack writes of each call instruction (by instr_index); None when they could not be determined.  Their
        # inputs (targets, specs, MLIL, resolvers) do not change during one analysis.
        self._writes: Dict[int, Optional[List[Tuple[int, int, str, object]]]] = {}
        self._params: Optional[List[object]] = None
        try:
            mlil = function.mlil
            self.mlil = mlil
            self.instructions = list(mlil.instructions) if mlil is not None else []
        except Exception as exc:
            log("debug", f"no MLIL for {getattr(function, 'name', '?')}: {exc}")
            self.mlil = None
            self.instructions = []
        self.complete = self.mlil is not None  # False: nothing in the function could be examined
        self.calls = [i for i in self.instructions if _is(i, _CALL_OPERATIONS)]

    # -- data flow

    def _definitions(self, var) -> list:
        if var not in self._defs:
            getter = getattr(self.mlil, "get_var_definitions", None)
            try:
                self._defs[var] = list(getter(var)) if callable(getter) else []
            except Exception:
                self._defs[var] = []
        return self._defs[var]

    def definition(self, var, at) -> object:
        """The instruction that gives ``var`` its value at instruction ``at`` (``None`` if unclear)."""
        defs = self._definitions(var)
        if not defs:
            return None
        index = _int(getattr(at, "instr_index", None))
        block = getattr(at, "il_basic_block", None) if index is not None else None
        start, end = _int(getattr(block, "start", None)), _int(getattr(block, "end", None))
        if index is not None and start is not None and end is not None:
            local = [d for d in defs if _int(getattr(d, "instr_index", None)) is not None and
                     start <= d.instr_index < index]
            if local:
                return max(local, key=lambda d: d.instr_index)
        if len(defs) == 1:
            only = defs[0]
            only_index = _int(getattr(only, "instr_index", None))
            if index is None or only_index is None or start is None or end is None or \
                    not (index <= only_index < end):
                return only
        return None

    def source(self, expr, at, depth: int = 0):
        """``expr`` with variables replaced by the expression assigned to them (as far as that is clear)."""
        return self.source_at(expr, at, depth)[0]

    def source_at(self, expr, at, depth: int = 0) -> Tuple[object, object]:
        """:meth:`source` and the instruction the returned expression belongs to."""
        while depth < MAX_DEPTH and _is(expr, _VAR_OPERATIONS):
            definition = self.definition(_var_of(expr), at)
            if definition is None or not _is(definition, ("MLIL_SET_VAR",)):
                return expr, at
            expr, at, depth = definition.src, definition, depth + 1
        return expr, at

    def object_key(self, expr, at) -> object:
        """What holds the interface pointer that ``expr`` evaluates to: a variable (after plain copies), a
        :class:`_GlobalSlot` for ``[g_pSvc]`` or a :class:`_FieldSlot` for ``this->m_pLocator``; ``None`` when
        it is none of these."""
        value, where = self.source_at(expr, at)
        slot = self._slot(value, where) if not _is(value, _VAR_OPERATIONS) else None
        if slot is None and _is(expr, _VAR_OPERATIONS):
            return self.root(expr, at)  # a variable (also one computed otherwise, such as rcx = rax + 8)
        return slot

    def _slot(self, value, where) -> object:
        """The :class:`_GlobalSlot` or :class:`_FieldSlot` that the load ``value`` reads, else ``None``."""
        if _is(value, _LOAD_STRUCT_OPERATIONS):
            base, offset = getattr(value, "src", None), _int(getattr(value, "offset", None))
        elif _is(value, _LOAD_OPERATIONS):
            base, offset = getattr(value, "src", None), 0
            if _is(base, ("MLIL_ADD",)):
                left, right = getattr(base, "left", None), getattr(base, "right", None)
                if _is(right, _CONSTANT_OPERATIONS):
                    base, offset = left, _constant_of(right)
                elif _is(left, _CONSTANT_OPERATIONS):
                    base, offset = right, _constant_of(left)
        else:
            return None
        if offset is None or base is None:
            return None
        address = _constant_of(base) if _is(base, _CONSTANT_OPERATIONS) else None
        if address is not None:
            return _GlobalSlot((address + offset) & self.mask)
        var = self.root(base, where) if _is(base, _VAR_OPERATIONS) else None
        return _FieldSlot(var, offset) if var is not None else None

    def type_hint(self, expr, key) -> Optional[str]:
        """The interface that the types say ``expr`` (an interface pointer held by ``key``) points to: the
        expression's type, the type of the variable it reads, a global's data-variable type or the type of the
        variable that holds it."""
        hint = _type_name(_expr_type(expr)) or _type_name(getattr(_var_of(expr), "type", None))
        if hint is None and isinstance(key, _GlobalSlot):
            try:
                data_var = self.bv.get_data_var_at(key.address)
            except Exception:
                data_var = None
            hint = _type_name(getattr(data_var, "type", None))
        elif hint is None and key is not None and not isinstance(key, _FieldSlot):
            hint = _type_name(getattr(key, "type", None))
        return hint

    def root(self, expr, at) -> object:
        """The variable that ``expr`` reads after following plain copies (``rcx = var_18``)."""
        for _depth in range(MAX_DEPTH):
            var = _var_of(expr)
            if var is None:
                return None
            definition = self.definition(var, at)
            if definition is None or not _is(definition, ("MLIL_SET_VAR",)) or not _is(definition.src,
                                                                                       _VAR_OPERATIONS):
                return var
            expr, at = definition.src, definition
        return _var_of(expr)

    def parameters(self) -> List[object]:
        if self._params is None:
            try:
                self._params = list(self.function.parameter_vars)
            except Exception:
                self._params = []
        return self._params

    def address_target(self, expr, at) -> Optional[Tuple[object, int]]:
        """``(var, offset)`` when ``expr`` is ``&var`` / ``&var + k`` (also through a register copy)."""
        expr = self.source(expr, at)
        if _is(expr, ("MLIL_ADDRESS_OF",)):
            return expr.src, 0
        if _is(expr, ("MLIL_ADDRESS_OF_FIELD",)):
            return expr.src, _int(getattr(expr, "offset", 0)) or 0
        if _is(expr, ("MLIL_ADD",)):
            left, right = getattr(expr, "left", None), getattr(expr, "right", None)
            for base, offset in ((left, right), (right, left)):
                constant = _constant_of(offset) if _is(offset, _CONSTANT_OPERATIONS) else None
                if constant is not None and _is(base, ("MLIL_ADDRESS_OF",)):
                    return base.src, constant
        return None

    def to_arg(self, param, at) -> Arg:
        target = self.address_target(param, at)
        if target is not None:
            return Arg.address_of(target[0], target[1])
        value = _constant_of(param)
        if value is not None:
            return Arg.const(value & self.mask)
        source = self.source(param, at)
        if source is not param:
            value = _constant_of(source)
            if value is not None:
                return Arg.const(value & self.mask)
        if _is(source, ("MLIL_ADD",)):
            left, right = getattr(source, "left", None), getattr(source, "right", None)
            for base, offset in ((left, right), (right, left)):
                constant = _constant_of(offset) if _is(offset, _CONSTANT_OPERATIONS) else None
                var = self.root(base, at) if constant is not None else None
                if var is not None:
                    return Arg.field(var, constant)
        var = self.root(param, at)
        if var is not None and not self._definitions(var):  # a parameter the function never reassigns
            for index, parameter in enumerate(self.parameters()):
                if parameter == var:
                    return Arg.param(index, var)
        return Arg.other()

    # -- call targets

    def _target_api(self, dest, at) -> Optional[str]:
        """The supported API that ``call dest`` calls: an import slot or thunk, ``call [slot]``, or a variable
        that holds one (through at most :data:`MAX_DEPTH` plain copies, so a copy cycle such as
        ``eax = ecx; ecx = eax`` in two blocks ends) or a ``GetProcAddress`` result."""
        for _depth in range(MAX_DEPTH + 1):
            target = _constant_of(dest)
            api = self.targets.get(target & self.mask) if target is not None else None
            if api is None and _is(dest, _LOAD_OPERATIONS):  # call [import slot], not folded
                slot = _constant_of(dest.src)
                api = self.targets.get(slot & self.mask) if slot is not None else None
            if api is not None or not _is(dest, _VAR_OPERATIONS):
                return api
            definition = self.definition(_var_of(dest), at)  # call rax, rax = GetProcAddress(h, "CoCreateInstance")
            if definition is not None and _is(definition, _CALL_OPERATIONS):
                return self.resolved_by_name(definition)
            if definition is None or not _is(definition, ("MLIL_SET_VAR",)):
                return None
            dest, at = definition.src, definition
        return None

    def resolved_by_name(self, call) -> Optional[str]:
        """The supported API whose address ``call`` (a ``GetProcAddress`` call) returns, else ``None``."""
        target = _constant_of(getattr(call, "dest", None))
        if target is None and _is(getattr(call, "dest", None), _LOAD_OPERATIONS):
            target = _constant_of(call.dest.src)
        if target is None or (target & self.mask) not in self.resolvers:
            return None
        params = list(getattr(call, "params", []) or [])
        if len(params) < 2:
            return None
        address = _constant_of(params[1])
        name = read_text(self.bv, address, max_chars=128) if address is not None and address > 0xFFFF else None
        return normalize_api_name(name) if name else None

    def _vtable_call(self, dest, at) -> Optional[Tuple[object, int, Optional[str]]]:
        """``(object variable, slot offset, interface from the types)`` of ``call [[obj] + offset]``."""
        expr = self.source(dest, at)
        if _is(expr, _LOAD_STRUCT_OPERATIONS):
            pointer, offset = getattr(expr, "src", None), _int(getattr(expr, "offset", None))
        elif _is(expr, _LOAD_OPERATIONS):
            inner = getattr(expr, "src", None)
            pointer, offset = inner, 0
            if _is(inner, ("MLIL_ADD",)):
                left, right = getattr(inner, "left", None), getattr(inner, "right", None)
                if _is(right, _CONSTANT_OPERATIONS):
                    pointer, offset = left, _constant_of(right)
                elif _is(left, _CONSTANT_OPERATIONS):
                    pointer, offset = right, _constant_of(left)
        else:
            return None
        if offset is None or pointer is None:
            return None
        pointer_var = _var_of(pointer)
        hint = _type_name(getattr(pointer_var, "type", None), vtable=True) if pointer_var is not None else None
        table, where = self.source_at(pointer, at)
        for typed in (pointer, table):  # the vtable pointer's own type, or that of the load it came from
            if hint is None:
                hint = _type_name(_expr_type(typed), vtable=True)
        if _is(table, _LOAD_OPERATIONS):
            obj = getattr(table, "src", None)
        elif _is(table, _LOAD_STRUCT_OPERATIONS) and _int(getattr(table, "offset", None)) == 0:
            obj = getattr(table, "src", None)
        else:
            return (None, offset, hint) if hint else None
        key = self.object_key(obj, where) if obj is not None else None
        if key is None:
            return (None, offset, hint) if hint else None
        if hint is None:
            value = self.source(obj, where)
            hint = self.type_hint(obj, key) or (self.type_hint(value, key) if value is not obj else None)
        return key, offset, hint

    # -- sites

    def _site(self, instr, api: str, spec: Optional[ApiSpec]) -> FoundCall:
        params = list(instr.params)[:MAX_ARGS]
        args = [self.to_arg(p, instr) for p in params]
        if spec is not None:
            for _role, index in spec.guid_args():
                if index < len(args) and args[index].kind == ARG_ADDRESS_OF:
                    args[index] = self.stack_guid(instr, args[index])
        elements: List[Arg] = []
        if spec is not None and spec.multi_qi is not None:
            elements = self.multi_qi(instr, args, spec.multi_qi)
        result = None
        if spec is not None and spec.returns is not None:  # rax = SHCreateMemStream(...): rax gets the IStream*
            outputs = list(getattr(instr, "output", None) or [])
            result = Arg.result(outputs[0]) if len(outputs) == 1 else None
        site = CallSite(int(instr.address), api, tuple(args), getattr(self.function, "name", None), tuple(elements),
                        result)
        return FoundCall(site, self.function, spec)

    def classify(self, instr) -> Optional[FoundCall]:
        dest = instr.dest
        api = self._target_api(dest, instr)
        if api is not None:
            spec = self.specs.get(api)
            return self._site(instr, api, spec) if spec is not None else None
        slot = self._vtable_call(dest, instr)
        if slot is None:
            return None
        obj, offset, hint = slot
        params = list(instr.params)
        this = self.object_key(params[0], instr) if params else None
        if offset == 0:
            if obj is None and hint is None:
                return None
            if obj is not None and this != obj:
                return None  # call [[x]] with another object as This: not a QueryInterface call
            return self._site(instr, QUERY_INTERFACE, self.specs.get(QUERY_INTERFACE))
        if not self.follow_methods:
            return None
        interface = self.facts.get(obj) if obj is not None else None
        if interface is None and isinstance(obj, _GlobalSlot):
            interface = self.global_facts.get(obj.address)
        if hint is not None and (interface is None or KNOWN_VTABLES.derives_from(hint, interface)):
            interface = hint  # the variable's type is at least as specific as what the calls showed
        if interface is None and isinstance(obj, _GlobalSlot):
            self.pending_globals.add(obj.address)  # another function may store an interface there
        if interface is None or interface not in KNOWN_VTABLES:
            return None
        vtable = KNOWN_VTABLES[interface]
        method = vtable.method_at_offset(offset, self.pointer_size)
        spec = method_spec(vtable, method) if method is not None else None
        if spec is None:
            return None
        return self._site(instr, spec.name, spec)

    def learn(self, call: ComCall) -> bool:
        """Record the interfaces that ``call`` stores in variables, globals and structure members, or returns;
        True if something is new.  A more derived interface replaces a base (QueryInterface for IDispatch)."""
        changed = False
        for output in call.outputs:
            arg = output.arg
            if arg.kind in (ARG_ADDRESS_OF, ARG_RESULT) and not arg.value and arg.var is not None:
                key: object = arg.var
            elif arg.kind == ARG_CONST:
                key = _GlobalSlot(arg.value & self.mask)
            elif arg.kind == ARG_FIELD and arg.var is not None:
                key = _FieldSlot(arg.var, arg.value)
            else:
                continue
            interface = output.interface or "IUnknown"
            if _record_fact(self.facts, key, interface):
                changed = True
            if isinstance(key, _GlobalSlot):
                _record_fact(self.global_facts, key.address, interface)
        return changed

    def run(self, resolver: Optional[Callable[[FoundCall], Optional[ComCall]]] = None) -> List[Tuple[FoundCall,
                                                                                                   Optional[ComCall]]]:
        """Every COM call site of the function; with ``resolver``, iterated until no new interface appears."""
        results: Dict[int, Tuple[FoundCall, Optional[ComCall]]] = {}
        for _pass in range(MAX_PASSES if resolver is not None else 1):
            changed = False
            for position, instr in enumerate(self.calls):
                if position in results and results[position][1] is not None:
                    continue
                if _cancelled(self.cancelled):
                    raise _Cancelled()
                try:
                    found = self.classify(instr)
                except _Cancelled:
                    raise
                except Exception as exc:  # one odd instruction must not end the analysis of the function
                    log("debug", f"skipped a call at {getattr(instr, 'address', 0):#x}: {exc}")
                    address = _int(getattr(instr, "address", None))
                    if address is not None:
                        self.failed.add(address)
                    continue
                if found is None:
                    continue
                call = resolver(found) if resolver is not None else None
                if position not in results or call is not None:
                    results[position] = (found, call)
                if call is not None and self.learn(call):
                    changed = True
            if not changed:
                break
        return [results[position] for position in sorted(results)]

    # -- values on the stack

    def _preceding(self, instr) -> Iterator[object]:
        """Instructions that run before ``instr`` on every path: its dominators' and its own block's, in order.

        At most :data:`MAX_SCAN_INSTRUCTIONS` are returned: the ones nearest to ``instr``.
        """
        block = getattr(instr, "il_basic_block", None)
        chain = []
        for _depth in range(64):
            if block is None:
                break
            chain.append(block)
            block = getattr(block, "immediate_dominator", None)
        index = _int(getattr(instr, "instr_index", None))
        numbers: List[int] = []
        for position, current in enumerate(chain):  # the call's own block first, then outwards
            start, end = _int(getattr(current, "start", None)), _int(getattr(current, "end", None))
            if start is None or end is None:
                continue
            if position == 0 and index is not None:
                end = min(end, index)
            room = MAX_SCAN_INSTRUCTIONS - len(numbers)
            if room <= 0:
                break
            numbers[:0] = list(range(max(start, end - room), end))
        for number in numbers:
            try:
                yield self.mlil[number]
            except Exception:
                return

    def _value_bytes(self, expr, size: int, at, depth: int = 0) -> Optional[bytes]:
        if size <= 0 or size > GUID_SIZE or depth > MAX_DEPTH:
            return None
        constant = _constant_of(expr) if _is(expr, _CONSTANT_OPERATIONS) else None
        if constant is not None:
            return (constant & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
        if _is(expr, _LOAD_OPERATIONS + _LOAD_STRUCT_OPERATIONS):
            address = _constant_of(getattr(expr, "src", None))
            if address is not None:
                return _read_bytes(self.bv, address + (_int(getattr(expr, "offset", 0)) or 0), size)
        if _is(expr, _VAR_OPERATIONS):
            definition = self.definition(_var_of(expr), at)
            if definition is not None and _is(definition, ("MLIL_SET_VAR",)):
                return self._value_bytes(definition.src, size, definition, depth + 1)
        return None

    def _write_target(self, instr) -> Optional[Tuple[int, int]]:
        """``(stack offset, size)`` that ``instr`` writes, for stores into stack variables."""
        size = _int(getattr(instr, "size", None))
        if size is None or size <= 0:
            return None
        if _is(instr, _SET_OPERATIONS):
            base = _stack_offset(getattr(instr, "dest", None))
            if base is None:
                return None
            return base + (_int(getattr(instr, "offset", 0)) or 0 if _is(instr, ("MLIL_SET_VAR_FIELD",)) else 0), size
        if _is(instr, ("MLIL_STORE",)):
            target = self.address_target(getattr(instr, "dest", None), instr)
            base = _stack_offset(target[0]) if target is not None else None
            return (base + target[1], size) if base is not None else None
        return None

    def _call_writes(self, instr) -> Iterator[Tuple[int, int, str, object]]:
        """Stack ranges a call can write: ``(offset, size, kind, extra)``; kinds ``producer``, ``copy``,
        ``clobber``."""
        dest = getattr(instr, "dest", None)
        params = list(getattr(instr, "params", []) or [])
        api = self._target_api(dest, instr)
        spec = self.specs.get(api) if api is not None else None
        if spec is None:
            slot = self._vtable_call(dest, instr)
            spec = self.specs.get(QUERY_INTERFACE) if slot is not None and slot[1] == 0 else None
        inputs = {index for _role, index in spec.guid_args()} if spec is not None else set()
        copy = self._copy_function(dest)
        for position, param in enumerate(params):
            if position in inputs:
                continue  # a const GUID* input of a known API: read, not written
            target = self.address_target(param, instr)
            base = _stack_offset(target[0]) if target is not None else None
            if base is None:
                continue
            offset = base + target[1]
            if spec is not None and spec.guid_out is not None and spec.guid_out[0] == position:
                yield offset, GUID_SIZE, "producer", (instr, spec)
            elif copy and position == 0 and len(params) >= 3:
                length = _constant_of(params[2])
                source = _constant_of(params[1])
                if length is not None and source is not None and 0 < length <= 4096:
                    yield offset, length, "copy", source
                else:
                    yield offset, 1 << 16, "clobber", None
            else:
                yield offset, 1 << 16, "clobber", None  # a callee with the variable's address may write it

    def _writes_of(self, instr) -> Optional[List[Tuple[int, int, str, object]]]:
        """:meth:`_call_writes` of the call ``instr``, computed once per instruction; ``None`` when they could not
        be determined (the caller then treats the call as overwriting everything)."""
        key = _int(getattr(instr, "instr_index", None))
        if key is not None and key in self._writes:
            return self._writes[key]
        try:
            writes: Optional[List[Tuple[int, int, str, object]]] = list(self._call_writes(instr))
        except _Cancelled:
            raise
        except Exception as exc:  # an odd preceding call must not abort the analysis of another call
            log("debug", f"could not tell what the call at {getattr(instr, 'address', 0):#x} writes: {exc}")
            writes = None
        if key is not None:
            self._writes[key] = writes
        return writes

    def _copy_function(self, dest) -> bool:
        target = _constant_of(dest)
        if target is None:
            return False
        try:
            symbol = self.bv.get_symbol_at(target)
        except Exception:
            return False
        name = getattr(symbol, "name", None)
        return isinstance(name, str) and (name in _COPY_FUNCTIONS or name.lstrip("_") in _COPY_FUNCTIONS)

    def stack_guid(self, call, arg: Arg) -> Arg:
        """``arg`` (``&var``) with the GUID the variable holds at ``call``: built from constant stores, copied
        from a global, or produced by ``CLSIDFromString``/``CLSIDFromProgID``."""
        base = _stack_offset(arg.var)
        if base is None:
            return arg
        start = base + arg.value
        known: List[Optional[int]] = [None] * GUID_SIZE
        producer = None
        for number, instr in enumerate(self._preceding(call)):
            _poll(self.cancelled, number)
            if _is(instr, _CALL_OPERATIONS):
                writes = self._writes_of(instr)
                if writes is None:  # unknown: the call may have overwritten anything
                    producer, known = None, [None] * GUID_SIZE
                    continue
                for offset, size, kind, extra in writes:
                    if offset >= start + GUID_SIZE or offset + size <= start:
                        continue
                    if kind == "producer" and offset == start:
                        producer, known = extra, [None] * GUID_SIZE
                    elif kind == "copy":
                        data = _read_bytes(self.bv, extra, size)
                        producer = None
                        for position in range(max(start, offset), min(start + GUID_SIZE, offset + size)):
                            known[position - start] = data[position - offset] if data is not None else None
                    else:
                        producer, known = None, [None] * GUID_SIZE
                continue
            written = self._write_target(instr)
            if written is None:
                continue
            offset, size = written
            if offset >= start + GUID_SIZE or offset + size <= start:
                continue
            producer = None
            data = self._value_bytes(getattr(instr, "src", None), size, instr) if size <= GUID_SIZE else None
            for position in range(max(start, offset), min(start + GUID_SIZE, offset + size)):
                known[position - start] = data[position - offset] if data is not None else None
        if producer is not None:
            return self._produced(producer, arg)
        if all(value is not None for value in known):
            return Arg.address_of(arg.var, arg.value, guid=GUID.from_bytes(bytes(known)))  # type: ignore[arg-type]
        return arg

    def _produced(self, producer, arg: Arg) -> Arg:
        instr, spec = producer
        params = list(getattr(instr, "params", []) or [])
        address = _constant_of(params[spec.text]) if spec.text is not None and spec.text < len(params) else None
        text = read_text(self.bv, address) if address is not None else None
        if not text:
            return arg
        if spec.text_role == "PROGID":
            return Arg.address_of(arg.var, arg.value, progid=text.strip(), text=text)
        found = guids_in_text(text, limit=1)
        return Arg.address_of(arg.var, arg.value, guid=found[0][1] if found else None, text=text)

    def _slot_value(self, call, offset: int) -> Optional[object]:
        """The expression last stored to the pointer-sized stack slot at ``offset`` before ``call``."""
        value = None
        for number, instr in enumerate(self._preceding(call)):
            _poll(self.cancelled, number)
            if _is(instr, _CALL_OPERATIONS):
                writes = self._writes_of(instr)
                if writes is None or any(o <= offset < o + s for o, s, _k, _e in writes):
                    value = None
                continue
            written = self._write_target(instr)
            if written is None or written[0] >= offset + self.pointer_size or written[0] + written[1] <= offset:
                continue
            value = (getattr(instr, "src", None), instr) if written == (offset, self.pointer_size) else None
        return value

    def multi_qi(self, call, args: Sequence[Arg], positions: Tuple[int, int]) -> List[Arg]:
        """The ``pIID`` of every element of a ``MULTI_QI`` array argument (as far as the stores show it)."""
        count_index, array_index = positions
        if max(positions) >= len(args) or args[count_index].kind != ARG_CONST:
            return []
        count = args[count_index].value
        if not 0 < count <= MAX_MULTI_QI:
            return []
        stride = -(-(2 * self.pointer_size + 4) // self.pointer_size) * self.pointer_size
        array = args[array_index]
        elements: List[Arg] = []
        if array.kind == ARG_CONST:  # a global array initialised in the file
            for number in range(count):
                pointer = _read_pointer(self.bv, array.value + number * stride)
                elements.append(Arg.const(pointer) if pointer else Arg.other())
            return elements
        base = _stack_offset(array.var) if array.kind == ARG_ADDRESS_OF else None
        if base is None:
            return []
        for number in range(count):
            found = self._slot_value(call, base + array.value + number * stride)
            if found is None:
                elements.append(Arg.other())
                continue
            expr, at = found
            target = self.address_target(expr, at)
            if target is not None:
                elements.append(self.stack_guid(call, Arg.address_of(target[0], target[1])))
                continue
            value = _constant_of(self.source(expr, at))
            elements.append(Arg.const(value & self.mask) if value is not None else Arg.other())
        return elements


def _record_fact(facts: Dict, key: object, interface: str) -> bool:
    """Remember that ``key`` holds ``interface`` (a more derived interface replaces a base); True if new."""
    known = facts.get(key)
    if known is None or (known != interface and KNOWN_VTABLES.derives_from(interface, known)):
        facts[key] = interface
        return True
    return False


def call_sites(bv, function, targets: Mapping[int, str], *, resolvers: Iterable[int] = ()) -> List[FoundCall]:
    """Calls in ``function`` (MLIL) of a supported API, of ``QueryInterface`` and of methods of typed interfaces."""
    return [found for found, _call in _Analysis(bv, function, targets, resolvers=resolvers).run()]


def called_globals(bv, functions: Iterable[object], targets: Mapping[int, str], *,
                   cancelled: CancelCallback = None) -> Set[int]:
    """Globals that ``functions`` call through (``call [g_pfn]``) and that are no known target yet."""
    found: Set[int] = set()
    for function in functions:
        if _cancelled(cancelled):
            break
        analysis = _Analysis(bv, function, targets)
        for instr in analysis.calls:
            dest = analysis.source(getattr(instr, "dest", None), instr)
            address = _constant_of(getattr(dest, "src", None)) if _is(dest, _LOAD_OPERATIONS) else None
            if address is not None and (address & analysis.mask) not in targets:
                found.add(address & analysis.mask)
    return found


def dynamic_targets(bv, functions: Iterable[object], resolvers: Iterable[int],
                    targets: Mapping[int, str], *, cancelled: CancelCallback = None) -> Dict[int, str]:
    """Globals that receive ``GetProcAddress(h, "<supported API>")`` -> that API."""
    found: Dict[int, str] = {}
    resolvers = set(resolvers)
    if not resolvers:
        return found
    for function in functions:
        if _cancelled(cancelled):
            break
        analysis = _Analysis(bv, function, targets, resolvers=resolvers)
        for instr in analysis.instructions:
            if not _is(instr, ("MLIL_STORE",)):
                continue
            address = _constant_of(getattr(instr, "dest", None))
            src = getattr(instr, "src", None)
            if address is None or not _is(src, _VAR_OPERATIONS):
                continue
            definition = analysis.definition(_var_of(src), instr)
            api = analysis.resolved_by_name(definition) if definition is not None and _is(
                definition, _CALL_OPERATIONS) else None
            if api is not None:
                found.setdefault(address & analysis.mask, api)
    return found


# --------------------------------------------------------------------------- types


class _ExistingTypes:
    """``name in existing`` asks the view lazily (see :meth:`TypeManager.exists`)."""

    def __init__(self, manager: "TypeManager") -> None:
        self._manager = manager

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self._manager.exists(name)

    def __iter__(self):
        return iter(())

    def __len__(self) -> int:
        return 0


class TypeManager:
    """Looks types up in the view, its platform and type libraries, and defines missing ones.

    ``read_only`` (the preview) changes nothing: type libraries are not imported from, and :meth:`define`
    only records what it would define (in :attr:`would_define`).
    """

    def __init__(self, bv, *, read_only: bool = False) -> None:
        self.bv = bv
        self.read_only = read_only
        self.calling_convention = "__stdcall" if _arch_name(bv) == "x86" else None
        self._exists: Dict[str, bool] = {}
        self._parsed: Dict[str, object] = {}
        self.defined: List[str] = []
        self.would_define: List[str] = []
        self.failures: List[str] = []

    def exists(self, name: str) -> bool:
        if name not in self._exists:
            self._exists[name] = self._lookup(name)
        return self._exists[name]

    def _lookup(self, name: str) -> bool:
        bv = self.bv
        getters = [getattr(bv, "get_type_by_name", None),
                   getattr(getattr(bv, "platform", None), "get_type_by_name", None)]
        if not self.read_only:
            getters.append(getattr(bv, "import_library_type", None))  # imports the type into the view when found
        else:  # look into the type libraries without importing anything
            try:
                libraries = list(getattr(bv, "type_libraries", None) or [])
            except Exception:
                libraries = []
            getters += [getattr(library, "get_named_type", None) for library in libraries]
        for getter in getters:
            if callable(getter):
                try:
                    if getter(name) is not None:
                        return True
                except Exception:
                    continue
        return False

    def existing(self, names: Iterable[str]) -> Set[str]:
        return {name for name in names if self.exists(name)}

    @property
    def view(self) -> _ExistingTypes:
        return _ExistingTypes(self)

    def define(self, bundle: TypeBundle) -> bool:
        """Parse ``bundle.source`` and define ``bundle.defines`` as user types; False if anything failed."""
        if not bundle.defines:
            return True
        if self.read_only:
            for name in bundle.defines:
                self.would_define.append(name)
                self._exists[name] = True
            return True
        try:
            result = self.bv.parse_types_from_string(bundle.source)
        except Exception as exc:  # SyntaxError for rejected C
            self.failures.append(str(exc))
            log("warn", f"Binary Ninja rejected the type definitions: {exc}")
            return False
        parsed = {str(name): value for name, value in dict(getattr(result, "types", None) or {}).items()}
        complete = True
        for name in bundle.defines:
            value = parsed.get(name)
            if value is None:
                complete = False
                self.failures.append(f"{name} missing from the parse result")
                continue
            try:
                self.bv.define_user_type(name, value)
            except Exception as exc:
                complete = False
                self.failures.append(f"{name}: {exc}")
                continue
            self.defined.append(name)
            self._exists[name] = True
        return complete

    def ensure_interfaces(self, names: Iterable[str]) -> Set[str]:
        """Names usable as types afterwards: existing ones plus bundled vtables defined now."""
        wanted = sorted({name for name in names if name})
        usable = {name for name in wanted if self.exists(name)}
        missing = [KNOWN_VTABLES[name] for name in wanted if name not in usable and name in KNOWN_VTABLES]
        if missing:
            types = KNOWN_VTABLES.types
            bundle = build_type_bundle(missing, calling_convention=self.calling_convention, existing=self.view,
                                       types=types)
            self.define(bundle)
            usable |= {v.name for v in missing if self._exists.get(v.name)}
        return usable

    def guid_type_name(self, role: str) -> Optional[str]:
        """``IID``/``CLSID``/``PROPERTYKEY`` when the view knows them (``PROPERTYKEY`` is defined from the
        fallback if needed), else ``GUID`` (defined from the fallback if needed)."""
        if role == ROLE_PKEY:
            return self.named_type("PROPERTYKEY")
        for candidate in ((role,) if role in (KIND_IID, KIND_CLSID) else ()) + ("GUID",):
            if self.exists(candidate):
                return candidate
        self.define(fallback_bundle(["GUID"], existing=self.existing(("_GUID",))))
        return "GUID" if self._exists.get("GUID") else None

    def _fallback_names(self) -> Set[str]:
        return self.existing(n for fallback in FALLBACK_TYPES.values() for n in fallback.defines)

    def named_type(self, name: str) -> Optional[str]:
        """``name`` if it exists, after defining it from :data:`~.core.vtable.FALLBACK_TYPES` if needed."""
        if not self.exists(name):
            try:
                bundle = fallback_bundle([name], existing=self._fallback_names())
            except ValueError:
                return None
            self.define(bundle)
        return name if self.exists(name) or self._exists.get(name) else None

    def parse(self, text: str):
        """A Type for C type text such as ``IWbemLocator*`` (cached), or ``None``."""
        if text not in self._parsed:
            try:
                self._parsed[text] = self.bv.parse_type_string(text)[0]
            except Exception as exc:
                log("debug", f"cannot parse type {text!r}: {exc}")
                self._parsed[text] = None
        return self._parsed[text]

    def array(self, element: str, count: int):
        """``element[count]`` as a Type, or ``None``."""
        base = self.parse(element)
        maker = getattr(getattr(bn, "Type", None), "array", None)
        if base is None or not callable(maker):
            return None
        try:
            return maker(base, count)
        except Exception as exc:
            log("debug", f"cannot build {element}[{count}]: {exc}")
            return None


# --------------------------------------------------------------------------- applying results


@dataclass
class ApplySummary:
    """What a run changed.  Each counter counts only real writes; an annotation that is already exactly in place
    (same type, name, comment or tag as a previous run left it) is counted once in ``unchanged`` instead, so
    re-running on an unchanged view reports no changes."""

    guids_typed: int = 0
    guids_named: int = 0
    guid_names_kept: int = 0
    guids_in_code: int = 0
    guid_comments: int = 0
    string_comments: int = 0
    calls_commented: int = 0
    calls_tagged: int = 0
    variables_typed: int = 0
    variables_renamed: int = 0
    variables_kept: int = 0
    guid_variables: int = 0
    wrapper_parameters: int = 0
    globals_typed: int = 0
    exports_typed: int = 0
    types_defined: int = 0
    stale_removed: int = 0
    unchanged: int = 0
    errors: int = 0

    def as_counts(self) -> Dict[str, int]:
        return {
            "GUID data variables typed": self.guids_typed,
            "GUID symbols written": self.guids_named,
            "existing GUID names kept": self.guid_names_kept,
            "GUIDs inside functions skipped": self.guids_in_code,
            "GUID comments": self.guid_comments,
            "string comments": self.string_comments,
            "call comments": self.calls_commented,
            "calls tagged": self.calls_tagged,
            "variables typed": self.variables_typed,
            "variables renamed": self.variables_renamed,
            "user variables kept": self.variables_kept,
            "GUID variables named": self.guid_variables,
            "wrapper parameters typed": self.wrapper_parameters,
            "global out-pointers typed": self.globals_typed,
            "exports typed": self.exports_typed,
            "types defined": self.types_defined,
            "stale annotations removed": self.stale_removed,
            "annotations already in place": self.unchanged,
            "errors": self.errors,
        }


@dataclass(frozen=True)
class RunOptions:
    alignment: int = 4
    name_guids: bool = True
    comment_guids: bool = False
    resolve_calls: bool = True
    comment_calls: bool = True
    type_variables: bool = True
    rename_variables: bool = True
    fallback_iunknown: bool = True
    name_unknown_guids: bool = True
    report_candidates: bool = False
    scan_strings: bool = True
    tag_calls: bool = True
    follow_methods: bool = True
    resolve_wrappers: bool = True


@dataclass
class RunResult:
    matches: List[GuidMatch] = field(default_factory=list)
    annotations: List[AnnotationResult] = field(default_factory=list)
    calls: List[AppliedCall] = field(default_factory=list)
    candidates: List[Tuple[int, GUID]] = field(default_factory=list)
    strings: List[StringGuid] = field(default_factory=list)
    summary: ApplySummary = field(default_factory=ApplySummary)
    notes: List[str] = field(default_factory=list)
    stats: Dict[str, int] = field(default_factory=dict)
    targets: Dict[str, int] = field(default_factory=dict)
    cancelled: bool = False
    preview: bool = False

    calls_disabled: bool = False

    @property
    def planned(self) -> List[GuidAnnotation]:
        return [entry.annotation for entry in self.annotations]

    def no_calls_reason(self) -> str:
        """Why the call table is empty: call analysis switched off, nothing imported, or nothing readable at the
        call sites."""
        if self.calls:
            return ""
        if self.calls_disabled:
            return (f"COM call analysis is disabled (setting {SETTINGS_GROUP}.resolveCalls), so no calls were "
                    "analysed.")
        if not self.targets:
            return ("No supported COM API is imported or named in this view (and no QueryInterface-shaped call was "
                    f"found in the {self.stats.get('functions analysed', 0)} function(s) analysed).")
        return (f"Supported APIs are present ({api_list(self.targets, 8)}), but none of the "
                f"{self.stats.get('call sites examined', 0)} call site(s) in {self.stats.get('functions analysed', 0)}"
                " function(s) could be read at MLIL.")


def api_list(targets: Mapping[str, int], limit: int = 12) -> str:
    """``CoCreateInstance, LoadRegTypeLib (2 addresses)``: the APIs a view has and, when several, how many import
    slots, thunks or named functions stand for each."""
    names = [api if count == 1 else f"{api} ({count} addresses)" for api, count in sorted(targets.items())[:limit]]
    return ", ".join(names) + (" ..." if len(targets) > limit else "")


def functions_containing(bv, address: int) -> List[object]:
    try:
        return list(bv.get_functions_containing(address) or [])
    except Exception:
        return []


def _inside_function(bv, address: int) -> bool:
    return bool(functions_containing(bv, address))


def _same_type(current, wanted) -> bool:
    """True when the type ``current`` (of a variable or data variable) already is ``wanted``."""
    if current is None or wanted is None:
        return False
    try:
        if current == wanted:
            return True
    except Exception:
        pass
    try:
        return str(current) == str(wanted)
    except Exception:
        return False


def _user_data_var_is(bv, address: int, var_type) -> bool:
    """True when ``address`` already holds a user data variable of type ``var_type`` (nothing to write)."""
    try:
        existing = bv.get_data_var_at(address)
    except Exception:
        return False
    return (existing is not None and not getattr(existing, "auto_discovered", True)
            and _same_type(getattr(existing, "type", None), var_type))


def _symbol_name_at(bv, address: int) -> Optional[str]:
    try:
        current = bv.get_symbol_at(address)
    except Exception:
        return None
    return getattr(current, "name", None) if current is not None else None


def _set_comment(target, address: int, line: str) -> bool:
    """Merge ``line`` into the comment at ``address`` of ``target`` (a view or function); False when the comment
    already reads like that and nothing was written."""
    existing = target.get_comment_at(address)
    merged = merge_comment(existing, line)
    if merged == (existing or ""):
        return False
    target.set_comment_at(address, merged)
    return True


def _plugin_data_var(existing, key: str, owned_data: Mapping[str, str], expected=None) -> bool:
    """True when the user data variable ``existing`` is still the plugin's: its type is the one the plugin
    gave it (``owned_data``) or assigns there now (``expected``).  A data variable the user defined, or one of
    the plugin's that the user retyped, has another type and is never retyped or deleted."""
    current = getattr(existing, "type", None)
    recorded = owned_data.get(key)
    if recorded is not None and _same_type(current, recorded):
        return True
    if isinstance(expected, str):  # type text (the preview, a GUID role): Binary Ninja may print "struct Name*"
        try:
            return current is not None and _type_text(str(current)) == _type_text(expected)
        except Exception:
            return False
    return expected is not None and _same_type(current, expected)


def _may_retype(bv, address: int, owned: Mapping[str, str], owned_data: Mapping[str, str], expected) -> bool:
    """True when ``address`` holds no user data variable, or one that is still the plugin's: the plugin named
    the address and the type is the plugin's (:func:`_plugin_data_var`)."""
    try:
        existing = bv.get_data_var_at(address)
    except Exception:
        existing = None
    if existing is None or getattr(existing, "auto_discovered", True):
        return True
    key = f"{address:x}"
    return key in owned and _plugin_data_var(existing, key, owned_data, expected)


def _symbol_owner(bv, name: str, address: int, taken: Mapping[str, int]) -> Optional[int]:
    if name in taken and taken[name] != address:
        return taken[name]
    try:
        symbols = bv.get_symbols_by_name(name) or []
    except Exception:
        symbols = []
    for symbol in symbols:
        other = getattr(symbol, "address", address)
        if other != address:
            return other
    return None


def _name_data(bv, address: int, name: str, owned: Dict[str, str],
               taken: Dict[str, int], *, dry_run: bool = False) -> Tuple[Optional[str], Optional[str]]:
    """Give ``address`` the symbol ``name`` (made unique): ``(name written, None)``, or ``(None, kept name)``
    when an existing name is kept.  ``dry_run`` only works out the answer."""
    try:
        current = bv.get_symbol_at(address)
    except Exception:
        current = None
    key = f"{address:x}"
    if current is not None and owned.get(key) != getattr(current, "name", None):
        return None, getattr(current, "name", None)  # a user, import, export or debug-info name: never replaced
    final = unique_name(name, address, _symbol_owner(bv, name, address, taken))
    if not dry_run and (current is None or current.name != final):
        bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, final))
    owned[key] = final
    taken[final] = address
    return final, None


def _poll(cancelled: CancelCallback, number: int) -> None:
    if number % CANCEL_POLL == 0 and _cancelled(cancelled):
        raise _Cancelled()


def _function_name(function) -> str:
    return str(getattr(function, "name", None) or f"sub_{getattr(function, 'start', 0):x}")


def _wrapper_name(function, specs: Mapping[str, ApiSpec], pending: Mapping[int, Tuple[object, ApiSpec]]) -> str:
    """The spec name of a derived wrapper: its function name, made unique by its address when that name is too
    long for a spec or already names an API or another wrapper (so it never shadows one)."""
    name = _function_name(function)
    start = getattr(function, "start", None)
    taken = name in specs or name in API_SPECS or any(spec.name == name for _f, spec in pending.values())
    if len(name) <= MAX_API_NAME and not taken:
        return name
    suffix = f"@{start:x}" if isinstance(start, int) and start >= 0 else "@?"
    return name[:MAX_API_NAME - len(suffix)] + suffix


def apply_guid_annotations(bv, annotations: Sequence[GuidAnnotation], options: RunOptions, types: TypeManager,
                           summary: ApplySummary, owned: Dict[str, str], *, cancelled: CancelCallback = None,
                           settled: Optional[Mapping[int, str]] = None,
                           owned_data: Optional[Dict[str, str]] = None) -> List[AnnotationResult]:
    """Type, name and comment the planned GUIDs; returns what happened to each.

    ``settled`` maps addresses whose current name came from a call this run did not analyse again to the
    reason; their name and type are kept (a scan alone must not undo what a call showed).  ``owned_data``
    records the types the plugin gave the data variables it defined (see :func:`_may_retype`); the ones
    defined here are added.
    """
    taken: Dict[str, int] = {}
    results: List[AnnotationResult] = []
    settled = settled or {}
    owned_data = owned_data if owned_data is not None else {}
    for number, annotation in enumerate(annotations):
        _poll(cancelled, number)
        try:
            if annotation.address in settled:
                summary.guid_names_kept += 1
                results.append(AnnotationResult(annotation, settled[annotation.address]))
                continue
            containing = functions_containing(bv, annotation.address)
            if containing:
                summary.guids_in_code += 1
                results.append(AnnotationResult(annotation, f"skipped: inside function "
                                                            f"{_function_name(containing[0])}"))
                continue
            if not options.name_guids and not options.comment_guids:
                results.append(AnnotationResult(annotation, f"not applied: naming is off (setting {SETTINGS_GROUP}.nameGuids)"))
                continue
            parts = []
            changed = confirmed = False  # something written / something found already in place
            if options.name_guids:
                type_name = types.guid_type_name(annotation.role)
                typed = False
                if type_name is not None and _may_retype(bv, annotation.address, owned, owned_data, type_name):
                    guid_type = types.parse(type_name)
                    if guid_type is not None:
                        if _user_data_var_is(bv, annotation.address, guid_type):
                            summary.unchanged += 1
                            confirmed = True
                        else:
                            bv.define_user_data_var(annotation.address, guid_type)
                            owned_data[f"{annotation.address:x}"] = str(guid_type)  # as Binary Ninja prints it
                            summary.guids_typed += 1
                            changed = True
                        typed = True
                previous = _symbol_name_at(bv, annotation.address)
                written, kept = _name_data(bv, annotation.address, annotation.symbol, owned, taken)
                renamed = f" as {written}" if written is not None and written != annotation.symbol else ""
                if written is None:
                    summary.guid_names_kept += 1
                elif written == previous:
                    summary.unchanged += 1
                    confirmed = True
                else:
                    summary.guids_named += 1
                    changed = True
                if typed and written is not None:
                    parts.append(f"typed {type_name} and named{renamed}")
                elif typed:
                    parts.append(f"typed {type_name}; existing name {kept} kept")
                elif written is not None:
                    parts.append(f"named{renamed}; existing data variable kept")
                else:
                    parts.append(f"existing name {kept} and data variable kept")
            if options.comment_guids:
                line = guid_comment(annotation.guid, annotation.names, annotation.property_key)
                if _set_comment(bv, annotation.address, line):
                    summary.guid_comments += 1
                    changed = True
                else:
                    summary.unchanged += 1
                    confirmed = True
                parts.append("commented" if options.name_guids else "commented (naming is off)")
            outcome = "; ".join(parts)
            if confirmed and not changed:
                outcome += " (already in place)"
            results.append(AnnotationResult(annotation, outcome))
        except _Cancelled:
            raise
        except Exception as exc:  # one bad address must not abort the batch
            summary.errors += 1
            results.append(AnnotationResult(annotation, f"error: {exc}"))
            log("warn", f"could not annotate the GUID at {annotation.address:#x}: {exc}")
    return results


def apply_strings(bv, strings: Sequence[StringGuid], summary: ApplySummary, *,
                  cancelled: CancelCallback = None) -> List[StringGuid]:
    """Comment every string that contains known GUIDs; returns the entries with their outcome."""
    by_address: Dict[int, List[StringGuid]] = {}
    for entry in strings:
        by_address.setdefault(entry.address, []).append(entry)
    results: List[StringGuid] = []
    for number, (address, entries) in enumerate(sorted(by_address.items())):
        _poll(cancelled, number)
        names = []
        for entry in entries:
            for info in entry.names[:1]:
                if info.symbol not in names:
                    names.append(info.symbol)
        outcome = ""
        if names:
            try:
                if _set_comment(bv, address, string_comment(names)):
                    summary.string_comments += 1
                    outcome = "commented"
                else:
                    summary.unchanged += 1
                    outcome = "commented (already in place)"
            except Exception as exc:
                summary.errors += 1
                outcome = f"error: {exc}"
        results.extend(StringGuid(e.address, e.guid, e.names, e.text,
                                  outcome if e.names else "not in the database") for e in entries)
    return results


def _variable_key(function, var) -> str:
    return f"{function.start:x}:{getattr(var, 'identifier', getattr(var, 'name', '?'))}"


def _unique_variable_name(function, var, base: str, used: Set[str]) -> str:
    try:
        names = {v.name for v in function.vars if v != var}
    except Exception:
        names = set()
    names |= used
    candidate, number = base, 2
    while candidate in names:
        candidate = f"{base}_{number}"
        number += 1
    used.add(candidate)
    return candidate


def _type_variable(function, var, var_type, base_name: str, options: RunOptions, summary: ApplySummary,
                   owned_vars: Dict[str, str], used: Set[str], *, rename: Optional[bool] = None,
                   counter: str = "variables_typed", count_rename: bool = True,
                   dry_run: bool = False) -> Tuple[bool, Optional[str], str]:
    """Type (and, with the setting renameVariables, rename) a local variable unless the user defined it;
    ``(typed, name, note)``.  ``dry_run`` only works out the answer.

    A write adds one to the ``summary`` field ``counter`` (and, with ``count_rename``, to ``variables_renamed``
    when the name changes); a variable that already has this type and name is not written again and counts as
    ``unchanged``."""
    key = _variable_key(function, var)
    current = getattr(var, "name", None)
    try:
        user_defined = bool(function.is_var_user_defined(var))
    except Exception:
        user_defined = False
    if user_defined and owned_vars.get(key) != current:
        summary.variables_kept += 1
        return False, current, "user-defined variable kept"
    rename = options.rename_variables if rename is None else rename
    name = _unique_variable_name(function, var, base_name, used) if rename else (current or "")
    if dry_run:
        return True, name, ""
    if user_defined and name == current and _same_type(getattr(var, "type", None), var_type):
        owned_vars[key] = name
        summary.unchanged += 1
        return True, name, ""
    function.create_user_var(var, var_type, name)
    owned_vars[key] = name
    setattr(summary, counter, getattr(summary, counter) + 1)
    if count_rename and name != current:
        summary.variables_renamed += 1
    return True, name, ""


def _type_global(bv, address: int, pointer_type, base_name: str, summary: ApplySummary, owned: Dict[str, str],
                 taken: Dict[str, int], owned_data: Dict[str, str], *,
                 dry_run: bool = False) -> Tuple[bool, Optional[str], str]:
    """Type a global out-pointer and name it ``g_<name>`` unless it already has a name (``dry_run``: only work
    out what would happen)."""
    pointer_size = _pointer_size(bv)
    valid = getattr(bv, "is_valid_offset", None)
    try:
        mapped = bool(valid(address)) if callable(valid) else True
    except Exception:
        mapped = False
    segment = None
    getter = getattr(bv, "get_segment_at", None)
    if callable(getter):
        try:
            segment = getter(address)
        except Exception:
            segment = None
    writable = segment is None or bool(getattr(segment, "writable", False)) or not getattr(segment, "executable",
                                                                                            False)
    if not mapped or address % pointer_size or not writable:
        return False, None, "out-pointer constant is not a writable global; not typed"
    if _inside_function(bv, address):
        return False, None, "out-pointer points into code; not typed"
    if not _may_retype(bv, address, owned, owned_data, pointer_type):
        return False, None, "existing user data variable kept"
    if not dry_run:
        if _user_data_var_is(bv, address, pointer_type):
            summary.unchanged += 1
        else:
            bv.define_user_data_var(address, pointer_type)
            owned_data[f"{address:x}"] = str(pointer_type)
            summary.globals_typed += 1
    name, kept = _name_data(bv, address, f"g_{base_name}", owned, taken, dry_run=dry_run)
    return True, name, "" if name else f"existing name kept: {kept}"


def _ensure_tag_type(bv) -> bool:
    getter = getattr(bv, "get_tag_type", None)
    creator = getattr(bv, "create_tag_type", None)
    try:
        if callable(getter) and getter(TAG_TYPE) is not None:
            return True
        if callable(creator):
            creator(TAG_TYPE, TAG_ICON)
            return True
    except Exception as exc:
        log("debug", f"could not create the {TAG_TYPE} tag type: {exc}")
    return False


def _tag_in_place(function, address: int, text: str) -> bool:
    """True when the only user tag of the plugin's type at ``address`` already reads ``text``."""
    getter = getattr(function, "get_tags_at", None)
    if not callable(getter):
        return False
    try:
        ours = [tag for tag in (getter(address, auto=False) or [])
                if getattr(getattr(tag, "type", None), "name", None) == TAG_TYPE]
    except Exception:
        return False
    return len(ours) == 1 and getattr(ours[0], "data", None) == text


def _tag_call(function, address: int, text: str) -> Optional[bool]:
    """Tag the call: True when the tag was written, False when it was already in place, None on failure."""
    remove = getattr(function, "remove_user_address_tags_of_type", None)
    add = getattr(function, "add_tag", None)
    if not callable(add):
        return None
    if _tag_in_place(function, address, text):
        return False
    try:
        if callable(remove):
            remove(address, TAG_TYPE)
        add(TAG_TYPE, text, address)
        return True
    except Exception as exc:
        log("debug", f"could not tag {address:#x}: {exc}")
        return None


def _output_label(call: ComCall, index: int) -> str:
    return call.spec.argument_name(index)


def _struct_member_hint(var, offset: int, interface: str) -> str:
    struct = _type_name(getattr(var, "type", None))
    if struct is None:
        return ""
    return f"; member +{offset:#x} of {struct} could be typed {interface}*"


def _holds_interface(arg: Arg) -> bool:
    """``&var`` or the variable that receives a return value: a variable that gets the interface pointer."""
    return arg.kind in (ARG_ADDRESS_OF, ARG_RESULT) and not arg.value and arg.var is not None


def apply_calls(bv, calls: Sequence[ComCall], functions: Mapping[Tuple[int, str], object], options: RunOptions,
                types: TypeManager, summary: ApplySummary, owned: Dict[str, str], owned_vars: Dict[str, str], *,
                cancelled: CancelCallback = None, notes: Optional[List[str]] = None,
                dry_run: bool = False, owned_data: Optional[Dict[str, str]] = None) -> List[AppliedCall]:
    """Type the out-pointers, name GUID variables, comment and tag the calls.

    ``dry_run`` (the preview) changes nothing and returns what a run would do: the variable names and types
    of the out-pointers, the IUnknown fallback and why an out-pointer cannot be typed.  It needs a read-only
    :class:`TypeManager` and copies of ``owned``, ``owned_vars`` and ``owned_data`` (the types the plugin
    gave the data variables it defined, see :func:`_may_retype`).
    """
    notes = notes if notes is not None else []
    owned_data = owned_data if owned_data is not None else {}
    choices: Dict[Tuple[int, str, int], Tuple[Optional[str], str]] = {}
    per_variable: Dict[Tuple[int, object], List[str]] = {}
    wanted: Set[str] = set()
    for call in calls:
        function = functions.get((call.site.address, call.spec.name))
        for output in call.outputs:
            if not options.type_variables:
                continue
            choice = choose_interface_type(output.interface, types.view, fallback_to_iunknown=options.fallback_iunknown)
            choices[(call.site.address, call.spec.name, output.index)] = choice
            if choice[1] in (TYPE_SOURCE_KNOWN, TYPE_SOURCE_FALLBACK) and choice[0]:
                wanted.add(choice[0])
            if _holds_interface(output.arg) and function is not None and choice[0]:
                per_variable.setdefault((function.start, output.arg.var), []).append(choice[0])
    decided: Dict[Tuple[int, object], Tuple[Optional[str], str]] = {}
    for key, interfaces in per_variable.items():
        decided[key] = choose_variable_interface(interfaces, KNOWN_VTABLES.derives_from)
        if decided[key][1]:
            notes.append(f"{getattr(key[1], 'name', key[1])} in function at {key[0]:#x}: {decided[key][1]}")
        if decided[key][0]:
            wanted.add(decided[key][0])
    before = len(types.defined)
    usable = types.ensure_interfaces(wanted) if wanted else set()
    summary.types_defined += len(types.defined) - before
    applied: List[AppliedCall] = []
    used_names: Dict[int, Set[str]] = {}
    typed_vars: Dict[Tuple[int, object], Tuple[Optional[str], Optional[str], str]] = {}
    taken: Dict[str, int] = {}
    tagging = not dry_run and options.tag_calls and _ensure_tag_type(bv)
    for number, call in enumerate(calls):
        _poll(cancelled, number)
        function = functions.get((call.site.address, call.spec.name))
        results: List[OutputResult] = []
        note = ""
        try:
            for output in call.outputs:
                results.append(_apply_output(bv, call, output, function, options, types, usable, choices, decided,
                                             typed_vars, used_names, summary, owned, owned_vars, taken,
                                             owned_data, dry_run=dry_run))
            if not call.outputs and options.type_variables and call.spec.primary_output is not None:
                note = _missing_output_note(call)
            if function is not None and not dry_run:
                _name_guid_variables(call, function, options, types, summary, owned_vars,
                                     used_names.setdefault(function.start, set()))
                _type_multi_qi(call, function, types, summary, owned_vars, used_names.setdefault(function.start, set()),
                               options)
            line = call_comment(call, outputs=results or None)
            if options.comment_calls and not dry_run:
                if _set_comment(function if function is not None else bv, call.site.address, line):
                    summary.calls_commented += 1
                else:
                    summary.unchanged += 1
            if tagging and function is not None:
                tagged = _tag_call(function, call.site.address, line[len(COMMENT_PREFIX):].strip())
                if tagged:
                    summary.calls_tagged += 1
                elif tagged is not None:
                    summary.unchanged += 1
        except _Cancelled:
            raise
        except Exception as exc:
            summary.errors += 1
            note = f"error: {exc}"
            log("warn", f"could not apply the call at {call.site.address:#x}: {exc}")
        primary = next((r for r in results if call.out is not None and r.index == call.spec.primary_output), None)
        applied.append(AppliedCall(call, primary.typed_as if primary else None,
                                   primary.source if primary and primary.typed_as else TYPE_SOURCE_NONE,
                                   primary.variable if primary else None,
                                   note or (primary.note if primary and len(results) == 1 else ""),
                                   tuple(results) if len(results) > 1 else ()))
    return applied


def _missing_output_note(call: ComCall) -> str:
    """Why a call that hands out an interface pointer has nothing that could be typed."""
    index = call.spec.out
    if index is None:
        return f"the returned {call.spec.returns}* is not stored in a variable; not typed"
    arg = call.site.args[index] if index < len(call.site.args) else None
    if arg is not None and arg.kind == ARG_PARAM:
        return f"out-pointer is parameter {arg.value + 1} of the function; see its callers"
    return "out-pointer is not the address of a variable or global; not typed"


def _apply_output(bv, call: ComCall, output, function, options: RunOptions, types: TypeManager, usable: Set[str],
                  choices, decided, typed_vars, used_names, summary: ApplySummary, owned, owned_vars,
                  taken, owned_data, *, dry_run: bool = False) -> OutputResult:
    label = _output_label(call, output.index)
    type_name, source = choices.get((call.site.address, call.spec.name, output.index), (None, TYPE_SOURCE_NONE))
    arg = output.arg
    var_key = (function.start, arg.var) if function is not None and arg.kind in (ARG_ADDRESS_OF,
                                                                                 ARG_RESULT) else None
    if var_key is not None and var_key in decided:
        chosen, conflict = decided[var_key]
        if chosen is None:
            return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                                conflict or "not typed", label)
        if chosen != type_name:
            type_name = chosen
            source = (TYPE_SOURCE_VIEW if chosen in types.view else
                      TYPE_SOURCE_FALLBACK if chosen == "IUnknown" and output.interface != "IUnknown" else
                      TYPE_SOURCE_KNOWN)
    if not options.type_variables:
        return OutputResult(output.index, output.interface, label=label)
    if type_name is not None and source != TYPE_SOURCE_VIEW and type_name not in usable:
        return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                            f"type {type_name} could not be defined", label)
    if type_name is None:
        return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                            f"no type for the interface (setting {SETTINGS_GROUP}.fallbackIUnknown)", label)
    pointer_type = types.parse(f"{type_name}*") if not dry_run else None
    if pointer_type is None and not dry_run:
        return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                            f"{type_name}* could not be parsed", label)
    base_name = variable_name(output.interface or type_name)
    if arg.kind in (ARG_ADDRESS_OF, ARG_RESULT):
        if function is None:
            return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                                "the call is not inside a function", label)
        if arg.value:
            return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                                "out-pointer is a field of a variable; not typed", label)
        if var_key in typed_vars:
            typed_as, variable, note = typed_vars[var_key]
            return OutputResult(output.index, output.interface, typed_as, source if typed_as else TYPE_SOURCE_NONE,
                                variable, note, label)
        typed, variable, note = _type_variable(function, arg.var, pointer_type, base_name, options, summary,
                                               owned_vars, used_names.setdefault(function.start, set()),
                                               dry_run=dry_run)
        typed_vars[var_key] = (type_name if typed else None, variable, note)
        return OutputResult(output.index, output.interface, type_name if typed else None,
                            source if typed else TYPE_SOURCE_NONE, variable, note, label)
    if arg.kind == ARG_CONST:
        global_type = f"{type_name}*" if dry_run else pointer_type  # the preview compares the type text
        typed, variable, note = _type_global(bv, arg.value, global_type, base_name, summary, owned, taken,
                                             owned_data, dry_run=dry_run)
        return OutputResult(output.index, output.interface, type_name if typed else None,
                            source if typed else TYPE_SOURCE_NONE, variable, note, label)
    if arg.kind == ARG_FIELD:
        base = getattr(arg.var, "name", "var")
        hint = _struct_member_hint(arg.var, arg.value, output.interface or type_name)
        return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                            f"out: {base}+{arg.value:#x} -> {output.interface or type_name}*; not typed{hint}", label)
    return OutputResult(output.index, output.interface, None, TYPE_SOURCE_NONE, None,
                        "out-pointer is not the address of a variable", label)


def _name_guid_variables(call: ComCall, function, options: RunOptions, types: TypeManager, summary: ApplySummary,
                         owned_vars: Dict[str, str], used: Set[str]) -> None:
    """Type and name the stack variables that hold GUID arguments (``clsid_WbemLocator``)."""
    if not options.name_guids:
        return
    for arg in call.local_guids():
        type_name = types.guid_type_name(arg.role if arg.role in (KIND_IID, KIND_CLSID) else KIND_GUID)
        guid_type = types.parse(type_name) if type_name is not None else None
        if guid_type is None:
            continue
        _type_variable(function, arg.local, guid_type, local_guid_name(arg), options, summary, owned_vars, used,
                       counter="guid_variables", count_rename=False)


def _type_multi_qi(call: ComCall, function, types: TypeManager, summary: ApplySummary, owned_vars: Dict[str, str],
                   used: Set[str], options: RunOptions) -> None:
    """Type a stack ``MULTI_QI`` array argument as ``MULTI_QI[n]`` named ``mqi``."""
    spec = call.spec
    if spec.multi_qi is None or not call.multi_qi or not options.type_variables:
        return
    array = call.site.args[spec.multi_qi[1]] if spec.multi_qi[1] < len(call.site.args) else None
    if array is None or array.kind != ARG_ADDRESS_OF or array.value:
        return
    if types.named_type("MULTI_QI") is None:
        return
    array_type = types.array("MULTI_QI", len(call.multi_qi))
    if array_type is None:
        return
    _type_variable(function, array.var, array_type, "mqi", options, summary, owned_vars, used, count_rename=False)


def _wrapper_out_type(spec: ApiSpec, types: TypeManager) -> Tuple[str, str]:
    """``(C type, name)`` of a wrapper's out-parameter: ``IWbemLocator** ppWbemLocator`` when the wrapper fixes
    the interface (its IID is a constant inside it), else ``void** ppv``."""
    interface = spec.out_interface
    if interface and interface in types.ensure_interfaces([interface]):
        return f"{interface}**", "p" + variable_name(interface)
    return "void**", "ppv"


def _apply_wrappers(wrappers: Mapping[int, Tuple[object, ApiSpec]], options: RunOptions, types: TypeManager,
                    summary: ApplySummary, owned_vars: Dict[str, str], cancelled: CancelCallback) -> None:
    """Type the parameters of wrapper functions: ``REFCLSID rclsid``, ``REFIID riid`` and ``void** ppv`` (or
    ``IFoo** ppFoo`` when the wrapper fixes the interface)."""
    if not options.type_variables:
        return
    for number, (function, spec) in enumerate(wrappers.values()):
        _poll(cancelled, number)
        try:
            parameters = list(function.parameter_vars)
        except Exception:
            continue
        used: Set[str] = set()
        roles = [(spec.clsid, "REFCLSID", "rclsid"), (spec.iid, "REFIID", "riid"), (spec.libid, "REFGUID", "rlibid"),
                 (spec.service, "REFGUID", "guidService")]
        if spec.out is not None:
            roles.append((spec.out,) + _wrapper_out_type(spec, types))
        for index, type_name, name in roles:
            if index is None or index >= len(parameters):
                continue
            resolved = type_name if type_name.endswith("**") else types.named_type(type_name)
            var_type = types.parse(resolved) if resolved else None
            if var_type is None:
                continue
            _type_variable(function, parameters[index], var_type, name, options, summary, owned_vars, used,
                           counter="wrapper_parameters", count_rename=False)


_EXPORT_PROTOTYPES = {
    "DllGetClassObject": "HRESULT DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)",
    "DllCanUnloadNow": "HRESULT DllCanUnloadNow()",
}


def _server_exports(bv) -> List[Tuple[str, object]]:
    """Exported COM server entry points (``DllGetClassObject``, ``DllCanUnloadNow``) with their functions."""
    found = []
    function_symbol = getattr(getattr(bn, "SymbolType", None), "FunctionSymbol", None)
    for name in _EXPORT_PROTOTYPES:
        try:
            symbols = bv.get_symbols_by_name(name) or []
        except Exception:
            symbols = []
        for symbol in symbols:
            if function_symbol is not None and getattr(symbol, "type", None) != function_symbol:
                continue
            try:
                function = bv.get_function_at(symbol.address)
            except Exception:
                function = None
            if function is not None and not getattr(function, "is_thunk", False):
                found.append((name, function))
    return found


def _type_exports(bv, exports: Sequence[Tuple[str, object]], types: TypeManager, summary: ApplySummary) -> None:
    for name, function in exports:
        try:
            if getattr(function, "has_user_type", False):
                continue
            for needed in ("HRESULT", "REFCLSID", "REFIID"):
                types.named_type(needed)
            prototype = types.parse(_EXPORT_PROTOTYPES[name])
            if prototype is None:
                continue
            function.set_user_type(prototype)
            summary.exports_typed += 1
        except Exception as exc:
            log("debug", f"could not type {name}: {exc}")


def _server_compares(bv, function, database: GUIDDatabase, mask: int) -> List[ComCall]:
    """The GUIDs that ``DllGetClassObject`` compares ``rclsid`` and ``riid`` with (calls and inline compares)."""
    analysis = _Analysis(bv, function, {})
    parameters = analysis.parameters()
    roles = {}
    if len(parameters) >= 1:
        roles[parameters[0]] = ("rclsid", KIND_CLSID)
    if len(parameters) >= 2:
        roles[parameters[1]] = ("riid", KIND_IID)
    found: List[ComCall] = []
    seen: Set[Tuple[int, int]] = set()

    def add(address: int, pointer: int, label: str, role: str) -> None:
        guid = read_guid(bv, pointer)
        if guid is None or guid.is_null or (pointer, address) in seen:
            return
        if database.lookup_kind(guid, role) is None and not plausible_guid_bytes(guid.to_bytes()):
            return
        seen.add((pointer, address))
        spec = ApiSpec(label, kind=KIND_COMPARE)
        found.append(ComCall(CallSite(address, label, (), getattr(function, "name", None)), spec,
                             (GuidArg(role, 0, pointer, guid, database.lookup_kind(guid, role)),)))

    for instr in analysis.instructions:
        try:
            if _is(instr, _CALL_OPERATIONS):
                params = list(instr.params)
                role = next((roles[analysis.root(p, instr)] for p in params if analysis.root(p, instr) in roles),
                            None)
                if role is None:
                    continue
                for param in params:
                    pointer = _constant_of(param)
                    if pointer is not None:
                        add(int(instr.address), pointer & mask, *role)
            elif _is(instr, ("MLIL_IF",)):
                condition = getattr(instr, "condition", None)
                if _is(condition, _COMPARE_OPERATIONS):
                    _inline_compare(analysis, instr, condition, roles, add, mask)
        except Exception as exc:
            log("debug", f"skipped a comparison at {getattr(instr, 'address', 0):#x}: {exc}")
    return found


def _inline_compare(analysis: _Analysis, instr, condition, roles, add, mask: int) -> None:
    """``[rclsid + k] == [CLSID_X + k]`` (an inlined ``IsEqualGUID``) names ``CLSID_X``."""
    sides = (getattr(condition, "left", None), getattr(condition, "right", None))

    def load_of(expr) -> Optional[Tuple[str, object, int]]:
        expr = analysis.source(expr, instr)
        if not _is(expr, _LOAD_OPERATIONS + _LOAD_STRUCT_OPERATIONS):
            return None
        pointer = getattr(expr, "src", None)
        offset = _int(getattr(expr, "offset", 0)) or 0
        if _is(pointer, ("MLIL_ADD",)) and _is(getattr(pointer, "right", None), _CONSTANT_OPERATIONS):
            offset += _constant_of(pointer.right) or 0
            pointer = pointer.left
        constant = _constant_of(pointer)
        if constant is not None:
            return "const", constant, offset
        var = analysis.root(pointer, instr)
        return ("var", var, offset) if var is not None else None

    left, right = load_of(sides[0]), load_of(sides[1])
    if left is None or right is None:
        return
    for one, other in ((left, right), (right, left)):
        # [rclsid + k] against [X + k]: the GUID compared with starts at X.
        if one[0] == "var" and one[1] in roles and other[0] == "const" and one[2] in (0, 4, 8, 12):
            add(int(instr.address), (other[1] + other[2] - one[2]) & mask, *roles[one[1]])


# --------------------------------------------------------------------------- provenance and stale annotations
#
# ORIGINS_KEY maps every annotation the plugin wrote to what produced it, so that a later run removes an
# annotation only when that origin was examined again and no longer produces it.  Entities:
#   s:<address>             a data symbol (and its data variable): a GUID or a global interface pointer
#   v:<function>:<var id>   a local variable typed or renamed (the key of VARIABLES_KEY)
#   c:<address>             the comment and the tag at a call
# Tokens (space separated):
#   scan                    found by the whole-view database scan
#   manual                  Define GUID Here / Name GUID Here
#   g=<32 hex digits>       the 16 bytes of the GUID that a symbol names
#   api@<site>              a call of an API (or QueryInterface) at <site>
#   method@<site>           an interface method call (setting followInterfaceMethods)
#   wrapper@<site>/<start>  a call of the wrapper function at <start> (setting resolveWrappers)
#   compare@<site>          a GUID comparison in DllGetClassObject
#   param@<start>           a parameter of the wrapper function at <start>

_SCAN = "scan"
_MANUAL = "manual"
_GUID_TOKEN = "g="


def _hex_or_none(text: str) -> Optional[int]:
    try:
        return int(text, 16) if text else None
    except ValueError:
        return None


def _symbol_entity(address: int) -> str:
    return f"s:{address:x}"


def _site_entity(address: int) -> str:
    return f"c:{address:x}"


def _variable_entity(function, var) -> str:
    return "v:" + _variable_key(function, var)


def _guid_token(guid: GUID) -> str:
    return _GUID_TOKEN + guid.to_bytes().hex()


def _call_token(call: ComCall, wrapper_starts: Mapping[str, int]) -> str:
    """The origin token of everything ``call`` annotates."""
    spec, site = call.spec, call.site.address
    if spec.kind == KIND_COMPARE:
        return f"compare@{site:x}"
    if spec.wraps is not None:
        start = wrapper_starts.get(spec.name)
        return f"wrapper@{site:x}/{start:x}" if start is not None else f"wrapper@{site:x}"
    if spec.kind == KIND_METHOD and spec.name != QUERY_INTERFACE:
        return f"method@{site:x}"
    return f"api@{site:x}"


def _fresh_origins(planned: Sequence[GuidAnnotation], calls: Sequence[ComCall],
                   owners: Mapping[Tuple[int, str], object],
                   wrappers: Mapping[int, Tuple[object, ApiSpec]]) -> Dict[str, Set[str]]:
    """What this run found, by entity: independent of the settings that only switch writing off (naming,
    comments, tags, typing), so that switching them off never tears down earlier annotations."""
    fresh: Dict[str, Set[str]] = {}

    def add(entity: str, *tokens: str) -> None:
        fresh.setdefault(entity, set()).update(tokens)

    for annotation in planned:
        add(_symbol_entity(annotation.address), _guid_token(annotation.guid))
        if "scan" in annotation.sources:
            add(_symbol_entity(annotation.address), _SCAN)
    wrapper_starts = {spec.name: start for start, (_function, spec) in wrappers.items()}
    for call in calls:
        token = _call_token(call, wrapper_starts)
        add(_site_entity(call.site.address), token)
        for arg in call.resolved_guids():
            add(_symbol_entity(arg.address), token, _guid_token(arg.guid))  # type: ignore[arg-type]
        function = owners.get((call.site.address, call.spec.name))
        for output in call.outputs:
            if output.arg.kind == ARG_CONST:
                add(_symbol_entity(output.arg.value), token)
            elif _holds_interface(output.arg) and function is not None:
                add(_variable_entity(function, output.arg.var), token)
        if function is None:
            continue
        for arg in call.local_guids():
            add(_variable_entity(function, arg.local), token)
        if call.spec.multi_qi is not None and call.multi_qi and call.spec.multi_qi[1] < len(call.site.args):
            array = call.site.args[call.spec.multi_qi[1]]
            if array.kind == ARG_ADDRESS_OF and not array.value and array.var is not None:
                add(_variable_entity(function, array.var), token)
    for start, (function, spec) in wrappers.items():
        try:
            parameters = list(function.parameter_vars)
        except Exception:
            continue
        for index in (spec.clsid, spec.iid, spec.libid, spec.service, spec.out):
            if index is not None and index < len(parameters):
                add(_variable_entity(function, parameters[index]), f"param@{start:x}")
    return fresh


@dataclass
class _Examined:
    """What a run examined again: the scan (whole view, complete) and the functions whose calls were analysed."""

    bv: object
    scan: bool = False
    alignment: int = 4
    ranges: Sequence[Tuple[int, int]] = ()
    resolve_calls: bool = False
    follow_methods: bool = False
    resolve_wrappers: bool = False
    complete: Set[int] = field(default_factory=set)
    compares: Set[int] = field(default_factory=set)
    failed: Set[int] = field(default_factory=set)
    _containing: Dict[int, Set[int]] = field(default_factory=dict)

    def _starts(self, address: int) -> Set[int]:
        if address not in self._containing:
            self._containing[address] = {getattr(f, "start", None) for f in functions_containing(self.bv, address)}
        return self._containing[address]

    def covers(self, token: str, address: Optional[int]) -> bool:
        """True when the origin ``token`` (of an annotation at ``address``) was examined again by this run."""
        if token == _SCAN:
            return (self.scan and address is not None and address % self.alignment == 0
                    and any(start <= address and address + GUID_SIZE <= end for start, end in self.ranges))
        kind, _sep, where = token.partition("@")
        site_text, _sep, wrapper_text = where.partition("/")
        site = _hex_or_none(site_text)
        if site is None or not self.resolve_calls or kind not in ("api", "method", "wrapper", "compare", "param"):
            return False  # "manual" and unknown tokens: only the GUID check below can retire them
        if kind == "param":
            return self.resolve_wrappers and site in self.complete
        if kind == "method" and not self.follow_methods:
            return False
        if kind == "wrapper":
            wrapper = _hex_or_none(wrapper_text)
            if not self.resolve_wrappers or wrapper is None or wrapper not in self.complete:
                return False
        if site in self.failed:
            return False
        return bool(self._starts(site) & (self.compares if kind == "compare" else self.complete))


def _settled_names(bv, planned: Sequence[GuidAnnotation], origins: Mapping[str, str], examined: _Examined,
                   owned: Mapping[str, str]) -> Dict[int, str]:
    """Planned GUIDs (found by the scan only) whose plugin-written name came from a call that this run did not
    examine again: address -> outcome text.  Their name and type stay as they are."""
    settled: Dict[int, str] = {}
    for annotation in planned:
        if "call" in annotation.sources:
            continue
        key = f"{annotation.address:x}"
        tokens = origins.get(_symbol_entity(annotation.address), "").split()
        calls = [t for t in tokens if "@" in t]
        if not calls or any(examined.covers(t, annotation.address) for t in calls):
            continue
        try:
            current = bv.get_symbol_at(annotation.address)
        except Exception:
            current = None
        name = getattr(current, "name", None)
        if name is not None and owned.get(key) == name and name != annotation.symbol:
            settled[annotation.address] = f"existing name {name} kept: it came from a call this run did not analyse"
    return settled


def _degraded_names(bv, planned: Sequence[GuidAnnotation], owned: Mapping[str, str]) -> Dict[int, str]:
    """With an incomplete database: planned GUIDs the database does not know whose current name the plugin
    wrote (it may have come from the missing data): address -> outcome text.  Their name and type are kept."""
    kept: Dict[int, str] = {}
    for annotation in planned:
        if annotation.known:
            continue
        try:
            current = bv.get_symbol_at(annotation.address)
        except Exception:
            current = None
        name = getattr(current, "name", None)
        if name is not None and owned.get(f"{annotation.address:x}") == name and name != annotation.symbol:
            kept[annotation.address] = f"existing name {name} kept: the GUID database is incomplete in this run"
    return kept


def _entity_address(entity: str) -> Optional[int]:
    if entity.startswith(("s:", "c:")):
        return _hex_or_none(entity[2:])
    return None


def _reconcile(bv, origins: Dict[str, str], fresh: Mapping[str, Set[str]], examined: _Examined,
               owned: Dict[str, str], owned_vars: Dict[str, str], summary: ApplySummary,
               cancelled: CancelCallback, owned_data: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Merge this run's origins into the stored ones and remove the annotations that have none left.

    An origin is dropped only when this run examined it again (:meth:`_Examined.covers`) and did not find it;
    a symbol is also retired when the bytes at its address are no longer the GUID it names.  Annotations of an
    earlier version without a record are left alone.  Returns the new records.
    """
    records: Dict[str, str] = {}
    owned_data = owned_data if owned_data is not None else {}
    for number, entity in enumerate(sorted(set(origins) | set(fresh))):
        _poll(cancelled, number)
        if entity.startswith("s:") and entity[2:] not in owned:
            continue  # nothing of ours there (any more)
        if entity.startswith("v:") and entity[2:] not in owned_vars:
            continue
        new = set(fresh.get(entity, ()))
        if entity not in origins:
            if new:
                records[entity] = " ".join(sorted(new))
            continue
        old = set(origins[entity].split())
        address = _entity_address(entity)
        kept = {t for t in old if not t.startswith(_GUID_TOKEN) and (t in new or not examined.covers(t, address))}
        kept |= {t for t in new if not t.startswith(_GUID_TOKEN)}
        guid = next((t for t in sorted(new) if t.startswith(_GUID_TOKEN)), None) or next(
            (t for t in sorted(old) if t.startswith(_GUID_TOKEN)), None)
        if kept and guid is not None and address is not None and entity.startswith("s:"):
            data = _read_bytes(bv, address, GUID_SIZE)
            if data is None or data.hex() != guid[len(_GUID_TOKEN):]:
                kept = set()  # the GUID the symbol names is not there any more
        if kept:
            records[entity] = " ".join(sorted(kept | ({guid} if guid else set())))
            continue
        try:
            _tear_down(bv, entity, owned, owned_vars, summary, owned_data)
        except Exception as exc:
            log("debug", f"could not remove the stale annotation {entity}: {exc}")
    return records


def _tear_down(bv, entity: str, owned: Dict[str, str], owned_vars: Dict[str, str], summary: ApplySummary,
               owned_data: Optional[Dict[str, str]] = None) -> None:
    """Remove one stale annotation (only while it is still the plugin's: same symbol or variable name; a data
    variable only while it has the type the plugin gave it, ``owned_data``)."""
    owned_data = owned_data if owned_data is not None else {}
    kind, key = entity[:2], entity[2:]
    if kind == "s:":
        address = int(key, 16)
        symbol = bv.get_symbol_at(address)
        if symbol is not None and getattr(symbol, "name", None) == owned.get(key):
            bv.undefine_user_symbol(symbol)
            undefine = getattr(bv, "undefine_user_data_var", None)
            data_var = bv.get_data_var_at(address)
            if callable(undefine) and data_var is not None and not getattr(data_var, "auto_discovered", True) \
                    and _plugin_data_var(data_var, key, owned_data):
                undefine(address)
            comment = bv.get_comment_at(address)
            if comment and COMMENT_PREFIX in comment:
                bv.set_comment_at(address, strip_comment(comment))
            summary.stale_removed += 1
        owned.pop(key, None)
        owned_data.pop(key, None)
    elif kind == "v:":
        start, _sep, identifier = key.partition(":")
        function = bv.get_function_at(int(start, 16))
        variables = list(function.vars) + list(function.parameter_vars) if function is not None else []
        for var in variables:
            if str(getattr(var, "identifier", "")) == identifier and getattr(var, "name", None) == owned_vars.get(key):
                function.delete_user_var(var)
                summary.stale_removed += 1
                break
        owned_vars.pop(key, None)
    elif kind == "c:":
        address = int(key, 16)
        removed = False
        for function in functions_containing(bv, address):
            comment = function.get_comment_at(address)
            if comment and COMMENT_PREFIX in comment:
                function.set_comment_at(address, strip_comment(comment))
                removed = True
            remove = getattr(function, "remove_user_address_tags_of_type", None)
            if callable(remove) and bv.get_tag_type(TAG_TYPE) is not None:
                remove(address, TAG_TYPE)
        comment = bv.get_comment_at(address)
        if comment and COMMENT_PREFIX in comment:
            bv.set_comment_at(address, strip_comment(comment))
            removed = True
        if removed:
            summary.stale_removed += 1


# --------------------------------------------------------------------------- whole runs


@dataclass
class _Resolution:
    """The calls of a run and what it examined: ``complete`` holds the start of every function whose calls were
    all analysed, ``failed_sites`` the calls whose analysis raised, ``truncated`` tells that the call-site limit
    ended the analysis early."""

    calls: List[ComCall] = field(default_factory=list)
    owners: Dict[Tuple[int, str], object] = field(default_factory=dict)
    wrappers: Dict[int, Tuple[object, ApiSpec]] = field(default_factory=dict)
    sites: int = 0
    functions: int = 0
    complete: Set[int] = field(default_factory=set)
    failed_sites: Set[int] = field(default_factory=set)
    truncated: bool = False


def resolve_calls(bv, database: GUIDDatabase, functions: Iterable[object], targets: Mapping[int, str], *,
                  cancelled: CancelCallback = None, progress: ProgressCallback = None,
                  resolvers: Iterable[int] = (), follow_methods: bool = True,
                  resolve_wrappers: bool = False, detail: Optional[_Resolution] = None
                  ) -> Tuple[List[ComCall], Dict[Tuple[int, str], object]]:
    """Find and resolve the COM calls in ``functions`` (and, with ``resolve_wrappers``, in the callers of
    functions that forward their parameters to such calls).

    Interfaces stored in globals are shared between the functions: a function that calls a method on a global
    which another function fills later in the run is analysed again (at most :data:`MAX_GLOBAL_ROUNDS` times).
    The callers of a new wrapper are analysed (again) with the wrapper's spec.
    """
    detail = detail if detail is not None else _Resolution()
    targets = dict(targets)
    specs: Dict[str, ApiSpec] = {}
    resolvers = set(resolvers)
    global_facts: Dict[int, str] = {}
    per_function: Dict[object, List[Tuple[FoundCall, ComCall]]] = {}
    sites_of: Dict[object, int] = {}
    waiting: Dict[object, Tuple[object, Set[int]]] = {}
    level_of: Dict[object, int] = {}
    analysed: Set[object] = set()
    text = functools.partial(read_text, bv)
    guid = functools.partial(read_guid, bv)

    def resolver(found: FoundCall) -> Optional[ComCall]:
        return resolve_call(found.site, guid, database, spec=found.spec, read_text=text)

    def finish() -> Tuple[List[ComCall], Dict[Tuple[int, str], object]]:
        detail.calls = list(unique_calls([call for entries in per_function.values() for _found, call in entries]))
        return detail.calls, detail.owners

    def analyse(function, new_wrappers: Dict[int, Tuple[object, ApiSpec]]) -> bool:
        """Analyse (or re-analyse) one function; False once the call-site limit is reached."""
        start = getattr(function, "start", None)
        analysis = _Analysis(bv, function, targets, specs=_SpecLookup(specs), resolvers=resolvers,
                             follow_methods=follow_methods, global_facts=global_facts, cancelled=cancelled)
        found = analysis.run(resolver)  # _Cancelled propagates to the callers of analyse()
        room = MAX_CALL_SITES - (detail.sites - sites_of.get(start, 0))
        truncated = len(found) > room
        found = found[:max(room, 0)]
        detail.sites += len(found) - sites_of.get(start, 0)
        sites_of[start] = len(found)
        per_function[start] = [(f, call) for f, call in found if call is not None]
        detail.failed_sites |= analysis.failed
        if analysis.pending_globals:
            waiting[start] = (function, set(analysis.pending_globals))
        else:
            waiting.pop(start, None)
        # A function that already stands for an API (an import thunk among them) is that API, never a wrapper of
        # it.  A thunk to a derived wrapper (an incremental-linking jump stub) still becomes a wrapper itself.
        may_wrap = resolve_wrappers and level_of[start] < MAX_WRAPPER_LEVELS and start not in targets
        for f, call in per_function[start]:
            detail.owners.setdefault((call.site.address, call.spec.name), f.function)
            if may_wrap and call.spec.kind != KIND_COMPARE and start not in detail.wrappers \
                    and start not in new_wrappers:
                name = _wrapper_name(function, specs, new_wrappers)
                try:
                    derived = derive_wrapper_spec(call, name)
                except ValueError as exc:
                    log("debug", f"skipping wrapper {name[:80]!r}: {exc}")
                    continue
                if derived is not None:
                    new_wrappers[start] = (function, derived)
        if truncated:
            log("warn", f"only the first {MAX_CALL_SITES} call sites are analysed")
            detail.truncated = True
            detail.complete.discard(start)
            return False
        if analysis.complete:
            detail.complete.add(start)
        return True

    pending = list(functions)
    for level in range(MAX_WRAPPER_LEVELS + 1):
        total = len(pending)
        new_wrappers: Dict[int, Tuple[object, ApiSpec]] = {}
        done: Set[object] = set()
        for number, function in enumerate(pending, 1):
            if _cancelled(cancelled):
                break
            start = getattr(function, "start", None)
            if start in done or (level == 0 and start in analysed):
                continue
            done.add(start)
            if start not in analysed:
                analysed.add(start)
                detail.functions += 1
                level_of[start] = level
            _progress(progress, f"analysing {number}/{total} {getattr(function, 'name', '?')}")
            try:
                if not analyse(function, new_wrappers):
                    return finish()
            except _Cancelled:  # the caller sees the cancellation through its own callback
                return finish()
        for _round in range(MAX_GLOBAL_ROUNDS):
            retry = [function for function, slots in list(waiting.values()) if slots & global_facts.keys()]
            if not retry or _cancelled(cancelled):
                break
            for function in retry:
                _progress(progress, f"analysing {getattr(function, 'name', '?')} again (interfaces in globals)")
                try:
                    if not analyse(function, new_wrappers):
                        return finish()
                except _Cancelled:
                    return finish()
        if not new_wrappers or _cancelled(cancelled):
            break
        pending = []
        for start, (function, spec) in new_wrappers.items():
            detail.wrappers[start] = (function, spec)
            specs[spec.name] = spec
            targets[start] = spec.name
            pending.extend(candidate_functions(bv, [start], cancelled=cancelled))  # callers are analysed again
    return finish()


class _SpecLookup(Mapping[str, ApiSpec]):
    """API_SPECS plus the wrapper specs derived during a run."""

    def __init__(self, extra: Mapping[str, ApiSpec]) -> None:
        self._extra = extra

    def __getitem__(self, name: str) -> ApiSpec:
        if name in self._extra:
            return self._extra[name]
        return API_SPECS[name]

    def __contains__(self, name: object) -> bool:
        return name in self._extra or name in API_SPECS

    def __iter__(self):
        return iter(list(self._extra) + list(API_SPECS))

    def __len__(self) -> int:
        return len(self._extra) + len(API_SPECS)


def _target_counts(targets: Mapping[int, str]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for api in targets.values():
        counts[api] = counts.get(api, 0) + 1
    return counts


def run(bv, database: GUIDDatabase, options: RunOptions, *, functions: Optional[Sequence[object]] = None,
        progress: ProgressCallback = None, cancelled: CancelCallback = None, preview: bool = False,
        database_complete: bool = True) -> RunResult:
    """Name GUIDs and type COM out-pointers in one undo step.

    Without ``functions`` the whole view is scanned for known GUIDs (and GUID
    text in strings) and every function that references a supported API or a
    known IID is analysed; with ``functions`` only their calls (and the GUIDs
    those calls use) are handled.  ``preview`` stops before anything is
    changed.  Nothing is changed when the run is cancelled, also during the
    apply phase (the undo transaction is reverted).  ``database_complete``
    False (the bundled database or an extra file could not be loaded) keeps
    the names that came from the missing data: the scan retires nothing and
    plugin-written names of GUIDs the database does not know are kept.
    """
    result = RunResult(preview=preview, calls_disabled=not options.resolve_calls)
    whole_view = functions is None
    scan_ranges: List[Tuple[int, int]] = []
    scan_truncated = False
    if whole_view:
        scan_ranges = view_ranges(bv)
        result.matches, scan_truncated = _scan_known_guids(bv, database, alignment=options.alignment,
                                                           ranges=scan_ranges, progress=progress,
                                                           cancelled=cancelled, limit=MAX_MATCHES)
        if options.scan_strings and not _cancelled(cancelled):
            _progress(progress, "reading strings")
            result.strings, strings_truncated = _scan_string_guids(bv, database, cancelled=cancelled,
                                                                   limit=MAX_STRING_GUIDS)
            if strings_truncated and not _cancelled(cancelled):
                result.notes.append(f"the scan of GUID text in strings is incomplete (a string list could not be "
                                    f"read or a limit was reached); at least {len(result.strings)} GUIDs in "
                                    "strings were found")
    calls: List[ComCall] = []
    owners: Dict[Tuple[int, str], object] = {}
    detail = _Resolution()
    exports: List[Tuple[str, object]] = []
    compares: Set[int] = set()
    if options.resolve_calls and not _cancelled(cancelled):
        targets = import_targets(bv)
        resolvers = resolver_targets(bv)
        if whole_view and resolvers:
            targets.update(dynamic_targets(bv, candidate_functions(bv, resolvers, cancelled=cancelled), resolvers,
                                           targets, cancelled=cancelled))
        elif resolvers:  # only the globals these functions call through: GetProcAddress results stored there
            called = called_globals(bv, functions, targets, cancelled=cancelled)  # type: ignore[arg-type]
            if called:
                found = dynamic_targets(bv, candidate_functions(bv, sorted(called), cancelled=cancelled), resolvers,
                                        targets, cancelled=cancelled)
                targets.update({address: api for address, api in found.items() if address in called})
        result.targets = _target_counts(targets)
        if functions is None:
            iids = [m.address for m in result.matches if any(n.kind == KIND_IID for n in m.names)]
            functions = candidate_functions(bv, list(targets) + iids + sorted(resolvers), cancelled=cancelled)
        calls, owners = resolve_calls(bv, database, functions, targets, cancelled=cancelled, progress=progress,
                                      resolvers=resolvers, follow_methods=options.follow_methods,
                                      resolve_wrappers=options.resolve_wrappers, detail=detail)
        exports = _server_exports(bv) if whole_view else [
            (name, f) for name, f in _server_exports(bv) if any(f.start == getattr(g, "start", None)
                                                                for g in functions)]
        for name, function in exports:
            if name == "DllGetClassObject":
                found_compares = _server_compares(bv, function, database, _pointer_mask(bv))
                compares.add(function.start)
                calls += found_compares
                for call in found_compares:
                    owners.setdefault((call.site.address, call.spec.name), function)
        calls = list(unique_calls(calls))
        for function, spec in detail.wrappers.values():
            result.notes.append(f"{_function_name(function)} forwards its parameters to {spec.wraps}; its callers "
                                "were analysed as calls of it")
    elif not options.resolve_calls:
        result.notes.append(f"COM call analysis is disabled (setting {SETTINGS_GROUP}.resolveCalls); only GUIDs were named")
    result.stats = {"functions analysed": detail.functions, "call sites examined": detail.sites}
    planned = plan_guid_annotations(result.matches, calls, name_unknown=options.name_unknown_guids)
    if options.report_candidates and not _cancelled(cancelled):
        result.candidates = find_candidates(bv, database, alignment=options.alignment, cancelled=cancelled)
    if _cancelled(cancelled):
        result.cancelled = True
        result.annotations = [AnnotationResult(a, "not applied (cancelled)") for a in planned]
        result.calls = [AppliedCall(call) for call in calls]
        return result
    state = _load_state(bv)
    owned = state.symbols
    owned_vars = state.variables
    owned_data = state.data_vars
    origins = state.origins
    examined = _Examined(bv, scan=whole_view and not scan_truncated and database_complete,
                         alignment=options.alignment, ranges=scan_ranges, resolve_calls=options.resolve_calls,
                         follow_methods=options.follow_methods, resolve_wrappers=options.resolve_wrappers,
                         complete=set(detail.complete), compares=compares, failed=set(detail.failed_sites))
    settled = _settled_names(bv, planned, origins, examined, owned)
    if not database_complete:
        result.notes.append("the GUID database is incomplete in this run (a database could not be loaded); "
                            "names written earlier were kept rather than retired or replaced")
        for address, outcome in _degraded_names(bv, planned, owned).items():
            settled.setdefault(address, outcome)
    if preview:
        preview_types = TypeManager(bv, read_only=True)
        result.annotations = preview_guid_annotations(bv, planned, options, preview_types, owned, settled,
                                                      owned_data=owned_data)
        result.calls = apply_calls(bv, calls, owners, options, preview_types, ApplySummary(), dict(owned),
                                   dict(owned_vars), notes=result.notes, dry_run=True,
                                   owned_data=dict(owned_data))
        return result
    _progress(progress, f"applying {len(planned)} GUIDs and {len(calls)} calls (cancel reverts everything)")
    types = TypeManager(bv)
    fresh = _fresh_origins(planned, calls, owners, detail.wrappers)
    before = len(types.defined)
    summary = ApplySummary()
    try:
        with _undo_group(bv):
            annotations: List[AnnotationResult] = []
            if options.name_guids or options.comment_guids:
                annotations = apply_guid_annotations(bv, planned, options, types, summary, owned,
                                                     cancelled=cancelled, settled=settled, owned_data=owned_data)
            else:
                annotations = [AnnotationResult(a, f"not applied: naming is off (setting {SETTINGS_GROUP}.nameGuids)")
                               for a in planned]
            summary.types_defined += len(types.defined) - before
            strings = apply_strings(bv, result.strings, summary, cancelled=cancelled) if result.strings else []
            notes: List[str] = []
            applied = apply_calls(bv, calls, owners, options, types, summary, owned, owned_vars,
                                  cancelled=cancelled, notes=notes, owned_data=owned_data)
            _apply_wrappers(detail.wrappers, options, types, summary, owned_vars, cancelled)
            if options.type_variables:
                _type_exports(bv, exports, types, summary)
            records = _reconcile(bv, origins, fresh, examined, owned, owned_vars, summary, cancelled, owned_data)
            _store_state(bv, _State(owned, owned_vars, records, state.writable, owned_data))
    except _Cancelled:
        result.cancelled = True
        result.annotations = [AnnotationResult(a, "not applied (cancelled)") for a in planned]
        result.calls = [AppliedCall(call) for call in calls]
        return result
    result.summary = summary
    result.annotations = annotations
    result.strings = strings or result.strings
    result.calls = applied
    result.notes.extend(notes)
    update = getattr(bv, "update_analysis", None)
    if callable(update):
        try:
            update()
        except Exception:
            pass
    return result


def _is_hex(text: str) -> bool:
    try:
        int(text, 16)
    except ValueError:
        return False
    return True


def preview_guid_annotations(bv, annotations: Sequence[GuidAnnotation], options: RunOptions, types: TypeManager,
                             owned: Mapping[str, str],
                             settled: Optional[Mapping[int, str]] = None, *,
                             owned_data: Optional[Mapping[str, str]] = None) -> List[AnnotationResult]:
    """What :func:`apply_guid_annotations` would do with each annotation, without changing anything."""
    taken: Dict[str, int] = {}
    settled = settled or {}
    owned_data = owned_data if owned_data is not None else {}
    return [AnnotationResult(a, settled[a.address] if a.address in settled else
                             _preview_outcome(bv, a, options, types, owned, taken, owned_data))
            for a in annotations]


def _preview_type_name(types: TypeManager, role: str) -> str:
    """The data type a run would give a GUID of ``role`` (see :meth:`TypeManager.guid_type_name`)."""
    wanted = guid_type_for_role(role)
    if wanted in ("IID", "CLSID") and not types.exists(wanted):
        return "GUID"
    return wanted


def _preview_outcome(bv, annotation: GuidAnnotation, options: RunOptions, types: TypeManager,
                     owned: Mapping[str, str], taken: Dict[str, int], owned_data: Mapping[str, str]) -> str:
    address = annotation.address
    containing = functions_containing(bv, address)
    if containing:
        return f"would be skipped: inside function {_function_name(containing[0])}"
    if not options.name_guids and not options.comment_guids:
        return f"would not be changed: naming is off (setting {SETTINGS_GROUP}.nameGuids)"
    actions: List[str] = []
    kept: List[str] = []
    if options.name_guids:
        type_name = _preview_type_name(types, annotation.role)
        try:
            existing = bv.get_data_var_at(address)
        except Exception:
            existing = None
        if not _may_retype(bv, address, owned, owned_data, type_name):
            kept.append("existing data variable kept")
        elif existing is None or str(getattr(existing, "type", "")) != type_name:
            actions.append(f"typed {type_name}")
        try:
            current = bv.get_symbol_at(address)
        except Exception:
            current = None
        current_name = getattr(current, "name", None)
        if current is not None and owned.get(f"{address:x}") != current_name:
            kept.append(f"existing name {current_name} kept")
        else:
            final = unique_name(annotation.symbol, address, _symbol_owner(bv, annotation.symbol, address, taken))
            taken[final] = address
            if current is None:
                actions.append("named" + (f" as {final}" if final != annotation.symbol else ""))
            elif current_name != final:
                actions.append(f"renamed from {current_name} to {final}")
    if options.comment_guids:
        line = guid_comment(annotation.guid, annotation.names, annotation.property_key)
        existing_comment = bv.get_comment_at(address)
        if merge_comment(existing_comment, line) != (existing_comment or ""):
            actions.append("commented")
    text = ("would be " + " and ".join(actions)) if actions else "no change: already annotated"
    return "; ".join([text] + kept)


# --------------------------------------------------------------------------- single-purpose commands


@dataclass(frozen=True)
class DefineResult:
    """What "Define GUID Here" did: the planned annotation, whether the type and the name were applied, and the
    name that was kept instead."""

    annotation: GuidAnnotation
    typed: bool
    named: Optional[str]
    kept_name: Optional[str] = None
    type_name: Optional[str] = None

    def message(self) -> str:
        item = self.annotation
        text = (f"0x{item.address:x}: {item.guid} is {item.symbol}" if item.known else
                f"0x{item.address:x}: {item.guid} is not in the GUID database")
        if self.named is not None:
            text += f"; symbol {self.named} written"
        else:
            text += f"; existing name {self.kept_name} kept"
        text += f"; typed as {self.type_name}" if self.typed else "; type not changed (existing data variable kept)"
        return text


def define_guid_at(bv, address: int, database: GUIDDatabase) -> Optional[DefineResult]:
    """Type and name the 16 bytes at ``address`` as a GUID (database name, else ``GUID_<digits>``).

    The 4 bytes after a known property-key format ID select the ``PKEY_*``
    name and the ``PROPERTYKEY`` type.  Existing names and user data
    variables are kept; the result says what was done.
    """
    guid = read_guid(bv, address)
    if guid is None:
        return None
    names = database.lookup_all(guid)
    pid_bytes = _read_bytes(bv, address + GUID_SIZE, 4)
    key_name = database.property_key(guid, int.from_bytes(pid_bytes, "little")) if pid_bytes else None
    if key_name is not None:
        pid = int.from_bytes(pid_bytes, "little")  # type: ignore[arg-type]
        annotation = GuidAnnotation(address, guid, ROLE_PKEY, key_name, True, names, ("manual",), (pid, key_name))
    elif names:
        annotation = GuidAnnotation(address, guid, names[0].kind, names[0].symbol, True, names, ("manual",))
    else:
        annotation = GuidAnnotation(address, guid, "GUID", guid_symbol(guid, None, "GUID"), False, (), ("manual",))
    types = TypeManager(bv)
    state = _load_state(bv)
    owned = state.symbols
    typed = False
    with _undo_group(bv):
        type_name = types.guid_type_name(annotation.role)
        # A user data variable that already has exactly this type cannot be told from the plugin's and is claimed.
        if type_name is not None and _may_retype(bv, address, owned, state.data_vars, type_name):
            guid_type = types.parse(type_name)
            if guid_type is not None:
                bv.define_user_data_var(address, guid_type)
                state.data_vars[f"{address:x}"] = str(guid_type)
                typed = True
        written, kept = _name_data(bv, address, annotation.symbol, owned, {})
        if written is not None:  # a manual definition stays until its GUID is no longer at the address
            origins = state.origins
            entity = _symbol_entity(address)
            tokens = {t for t in origins.get(entity, "").split() if not t.startswith(_GUID_TOKEN)}
            origins[entity] = " ".join(sorted(tokens | {_MANUAL, _guid_token(guid)}))
        _store_state(bv, state)
    return DefineResult(annotation, typed, written, kept, type_name)


def identify_at(bv, address: int, database: GUIDDatabase) -> str:
    """What the bytes at ``address`` are (a known GUID, a property key, GUID text), without changing anything."""
    guid = read_guid(bv, address)
    lines = []
    if guid is not None:
        pid_bytes = _read_bytes(bv, address + GUID_SIZE, 4)
        pid = int.from_bytes(pid_bytes, "little") if pid_bytes else None
        key = database.property_key(guid, pid) if pid is not None else None
        if key is not None and not database.lookup_all(guid):
            lines.append(f"0x{address:x}: {guid}: the format ID of a property key")
        else:
            lines.append(f"0x{address:x}: " + describe_guid(database, guid))
        if key is not None:
            lines.append(f"with the property ID {pid} after it: {key} (a PROPERTYKEY)")
    text = read_text(bv, address)
    for _offset, found in guids_in_text(text or "", limit=4):
        lines.append(f"0x{address:x}: string containing " + describe_guid(database, found))
    if not lines:
        return f"0x{address:x}: 16 bytes cannot be read here and there is no GUID text"
    return "\n".join(lines)


def define_interfaces(bv, names: Iterable[str]) -> Tuple[List[str], List[str], List[str]]:
    """Define the interfaces ``names`` the view lacks: ``(defined, already present, failed with reason)``."""
    names = [name for name in dict.fromkeys(names) if name in KNOWN_VTABLES]
    types = TypeManager(bv)
    with _undo_group(bv):  # exists() imports type-library types into the view: part of this one undo step
        present = sorted(name for name in names if types.exists(name))
        usable = types.ensure_interfaces(names)
    defined = sorted(name for name in usable if name not in present)
    failed = sorted(name for name in names if name not in usable)
    reason = "; ".join(types.failures[:3]) or "Binary Ninja did not accept the definition"
    return defined, present, [f"{name} ({reason})" for name in failed]


def define_known_interfaces(bv) -> Tuple[List[str], List[str]]:
    """Define the common interfaces (:data:`~.core.vtable.COMMON_INTERFACES`); ``(defined, already present)``."""
    defined, present, _failed = define_interfaces(bv, COMMON_INTERFACES)
    return defined, present


def describe_guid(database: GUIDDatabase, guid: GUID) -> str:
    names: Tuple[GUIDInfo, ...] = database.lookup_all(guid)
    if not names:
        return f"{guid}: not in the GUID database"
    return f"{guid}: " + ", ".join(info.symbol for info in names)


@dataclass
class RemovalSummary:
    """What :func:`remove_annotations` removed; ``cancelled``: nothing (the undo group was reverted)."""

    symbols: int = 0
    data_variables: int = 0
    comments: int = 0
    variables: int = 0
    tags: int = 0
    cancelled: bool = False

    def as_text(self) -> str:
        parts = [f"{self.symbols} symbol(s)", f"{self.data_variables} data variable(s)", f"{self.comments} "
                 "comment(s)", f"{self.variables} variable(s)", f"{self.tags} tag type(s)"]
        return "removed " + ", ".join(parts)


def _function_comments(function) -> Dict[int, str]:
    try:
        return dict(function.comments)
    except Exception:
        return {}


def remove_annotations(bv, cancelled: CancelCallback = None) -> RemovalSummary:
    """Undo everything earlier runs wrote, in one undo step: the plugin's symbols and their data variables,
    ``[com-guid]`` comment lines, the variables it typed or renamed and the ``COM call`` tags.

    ``cancelled`` is polled every :data:`CANCEL_POLL` symbols, variables, comments and functions; a cancelled
    removal reverts the undo group and returns a summary with ``cancelled`` set (nothing was changed).
    """
    try:
        return _remove_annotations(bv, cancelled)
    except _Cancelled:
        return RemovalSummary(cancelled=True)


def _remove_annotations(bv, cancelled: CancelCallback) -> RemovalSummary:
    summary = RemovalSummary()
    state = _load_state(bv)
    owned = state.symbols
    owned_vars = state.variables
    owned_data = state.data_vars
    with _undo_group(bv):
        for number, (key, name) in enumerate(owned.items()):
            _poll(cancelled, number)
            if not _is_hex(key):
                continue
            address = int(key, 16)
            try:
                symbol = bv.get_symbol_at(address)
                if symbol is not None and getattr(symbol, "name", None) == name:
                    bv.undefine_user_symbol(symbol)
                    summary.symbols += 1
                    data_var = bv.get_data_var_at(address)
                    if data_var is not None and not getattr(data_var, "auto_discovered", True) \
                            and _plugin_data_var(data_var, key, owned_data):  # not one the user defined or retyped
                        bv.undefine_user_data_var(address)
                        summary.data_variables += 1
            except Exception as exc:
                log("debug", f"could not remove the symbol at {address:#x}: {exc}")
        by_function: Dict[int, List[Tuple[str, str]]] = {}
        for key, name in owned_vars.items():
            start, _sep, identifier = key.partition(":")
            if _is_hex(start):
                by_function.setdefault(int(start, 16), []).append((identifier, name))
        for number, (start, entries) in enumerate(by_function.items()):
            _poll(cancelled, number)
            try:
                function = bv.get_function_at(start)
            except Exception:
                function = None
            if function is None:
                continue
            wanted = dict(entries)
            try:
                variables = list(function.vars) + list(function.parameter_vars)
            except Exception:
                variables = []
            for var in variables:
                identifier = str(getattr(var, "identifier", ""))
                if identifier in wanted and getattr(var, "name", None) == wanted[identifier]:
                    try:
                        function.delete_user_var(var)
                        summary.variables += 1
                        del wanted[identifier]
                    except Exception as exc:
                        log("debug", f"could not reset {var}: {exc}")
        comments: Dict[int, str] = {}
        try:
            comments = dict(bv.address_comments)
        except Exception:
            comments = {}
        for number, (address, comment) in enumerate(comments.items()):
            _poll(cancelled, number)
            if comment and COMMENT_PREFIX in comment:
                bv.set_comment_at(address, strip_comment(comment))
                summary.comments += 1
        for number, function in enumerate(list(getattr(bv, "functions", []) or [])):
            _poll(cancelled, number)
            for address, comment in _function_comments(function).items():
                if comment and COMMENT_PREFIX in comment:
                    function.set_comment_at(address, strip_comment(comment))
                    summary.comments += 1
        getter = getattr(bv, "get_tag_type", None)
        remover = getattr(bv, "remove_tag_type", None)
        try:
            if callable(getter) and callable(remover) and getter(TAG_TYPE) is not None:
                remover(TAG_TYPE)
                summary.tags += 1
        except Exception as exc:
            log("debug", f"could not remove the {TAG_TYPE} tags: {exc}")
        if state.writable:  # a newer plugin's state is kept (it is not this version's to discard)
            _remove_metadata(bv, STATE_KEY)
        for key in _LEGACY_KEYS:
            _remove_metadata(bv, key)
    return summary


def guid_info_from_input(kind: str, name: str) -> GUIDInfo:
    """The database entry for a name the user typed: a full symbol (``IID_IFoo``) or a name of ``kind``."""
    if kind == KIND_GUID:
        parsed = parse_symbol(name)
        if parsed is None:
            raise ValueError(f"{name!r} is not a C identifier")
        return GUIDInfo(name, KIND_GUID) if parsed.kind != KIND_GUID else parsed
    for prefix in (f"{kind}_", "DIID_" if kind == KIND_IID else None):
        if prefix and name.startswith(prefix):
            name = name[len(prefix):]
            break
    return GUIDInfo(name, kind)
