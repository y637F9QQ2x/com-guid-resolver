"""Plugin registration (settings, commands) and the command implementations."""

from __future__ import annotations

import dataclasses
import functools
import json
import os
import threading
import traceback
from dataclasses import dataclass
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from . import storage
from .core import database as core_database
from .core.comcalls import API_SPECS
from .core.database import (KIND_CLSID, KIND_GUID, KIND_IID, KIND_LIBID, GUIDDatabase, GUIDInfo, load_bundled,
                            merged_database)
from .core.errors import ParseError
from .core.guid import GUID
from .core.report import database_markdown, results_markdown, results_plaintext, search_markdown
from .core.vtable import COMMON_INTERFACES, KNOWN_VTABLES

__all__ = [
    "COMMANDS",
    "DatabaseSelection",
    "MENU",
    "Options",
    "ResolveTask",
    "SETTINGS",
    "SETTINGS_GROUP",
    "SearchTask",
    "current_database",
    "register",
]

MENU = "COM GUID Resolver"
SETTINGS_GROUP = adapter.SETTINGS_GROUP
ALIGNMENTS = (1, 2, 4, 8, 16)
USER_DATABASE_SOURCE = "names added with COM GUID Resolver's Name GUID Here"

_REGISTERED = False
_NOT_PROJECT_OR_RESOURCE = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("alignment", {
        "title": "GUID alignment",
        "type": "string",
        "default": "4",
        "enum": ["1", "2", "4", "8", "16"],
        "enumDescriptions": [
            "Every byte offset: also finds GUIDs packed into unaligned structures (slowest, most matches)",
            "2-byte boundaries",
            "4-byte boundaries: where compilers place GUIDs (recommended)",
            "8-byte boundaries",
            "16-byte boundaries: only GUIDs aligned like SSE data",
        ],
        "description": "Known GUIDs are searched at addresses that are a multiple of this value.",
    }),
    ("nameGuids", {
        "title": "Name and type GUIDs",
        "type": "boolean",
        "default": True,
        "description": ("Define a GUID data variable with an IID_/CLSID_/LIBID_ (or FOLDERID_, SID_, PKEY_ ...) symbol "
                        "at every known GUID. Existing names (user, import, export, debug information) are kept."),
    }),
    ("commentGuids", {
        "title": "Comment GUIDs",
        "type": "boolean",
        "default": False,
        "description": "Also write a comment with the GUID text and all its names at every GUID.",
    }),
    ("scanStrings", {
        "title": "Find GUIDs in strings",
        "type": "boolean",
        "default": True,
        "description": ("Look for GUIDs written as text ({8-4-4-4-12}) in the strings of the view, such as elevation "
                        "monikers or CLSID registry paths, and comment the strings that contain known GUIDs."),
    }),
    ("resolveCalls", {
        "title": "Resolve COM calls",
        "type": "boolean",
        "default": True,
        "description": ("Analyse calls of CoCreateInstance and the other supported COM APIs (about 1,100), "
                        "IUnknown::QueryInterface and the methods of the interfaces they return. The per-function "
                        "command always does this."),
    }),
    ("followInterfaceMethods", {
        "title": "Follow interface methods",
        "type": "boolean",
        "default": True,
        "description": ("Resolve calls of interface methods (IWbemLocator::ConnectServer, IWbemServices::ExecQuery, "
                        "...) on the pointers found, and type the interfaces they return."),
    }),
    ("resolveWrappers", {
        "title": "Resolve wrapper functions",
        "type": "boolean",
        "default": True,
        "description": ("When a function passes its own parameters on as the CLSID, IID or out-pointer of a COM call, "
                        "analyse its callers too (two levels) and type the wrapper's parameters."),
    }),
    ("commentCalls", {
        "title": "Comment COM calls",
        "type": "boolean",
        "default": True,
        "description": "Write a comment naming the CLSID, IID and interface at every analysed call.",
    }),
    ("tagCalls", {
        "title": "Tag COM calls",
        "type": "boolean",
        "default": True,
        "description": "Add a \"COM call\" tag at every analysed call, so the Tags pane lists them.",
    }),
    ("typeVariables", {
        "title": "Type interface pointers",
        "type": "boolean",
        "default": True,
        "description": ("Give the variable that receives the interface pointer the interface type. User-defined "
                        "variables are not changed."),
    }),
    ("renameVariables", {
        "title": "Rename interface pointers",
        "type": "boolean",
        "default": True,
        "description": "Rename such variables after the interface (pWbemLocator for IWbemLocator).",
    }),
    ("fallbackIUnknown", {
        "title": "IUnknown for other interfaces",
        "type": "boolean",
        "default": True,
        "description": ("Type pointers to interfaces without a vtable or a type in the view as IUnknown*, whose first "
                        "three methods every COM interface shares."),
    }),
    ("nameUnknownGuids", {
        "title": "Name unknown GUID arguments",
        "type": "boolean",
        "default": True,
        "description": ("Name GUIDs that COM calls use but the database does not know after their role and value, "
                        "e.g. CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF."),
    }),
    ("reportCandidates", {
        "title": "Report unknown GUID-like values",
        "type": "boolean",
        "default": False,
        "description": ("List structurally plausible GUIDs (RFC 4122 version and variant bits, or the OLE "
                        "...-C000-000000000046 form) in non-executable segments that are referenced but not in the "
                        "database. Heuristic; nothing is annotated."),
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after each run.",
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
    ("databasePaths", {
        "title": "Extra GUID databases",
        "type": "array",
        "elementType": "string",
        "default": [],
        "description": ("Paths of .json or .json.gz files in the com-guid-database format (see README) merged with "
                        "the bundled database; their names win when a GUID is in both. Name GUID Here adds to the "
                        "first one."),
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    run: adapter.RunOptions
    show_report: bool
    database_paths: Tuple[str, ...]
    notes: Tuple[str, ...] = ()

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str, getter: str):
            # An unregistered key would make Binary Ninja return a type default (False, 0, ""), not ours.
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), bv)
            except Exception:  # API differences: fall back to the default
                return _DEFAULTS[name]

        def flag(name: str) -> bool:
            return bool(read(name, "get_bool"))

        notes: List[str] = []
        raw = read("alignment", "get_string")
        try:
            alignment = int(str(raw).strip())
        except (TypeError, ValueError):
            alignment = None
        if alignment not in ALIGNMENTS:
            notes.append(f"GUID alignment {raw!r} is not one of 1, 2, 4, 8, 16; 4 is used")
            adapter.log("warn", notes[-1])
            alignment = 4
        paths = read("databasePaths", "get_string_list") or []
        run = adapter.RunOptions(
            alignment=alignment,
            name_guids=flag("nameGuids"),
            comment_guids=flag("commentGuids"),
            resolve_calls=flag("resolveCalls"),
            comment_calls=flag("commentCalls"),
            type_variables=flag("typeVariables"),
            rename_variables=flag("renameVariables"),
            fallback_iunknown=flag("fallbackIUnknown"),
            name_unknown_guids=flag("nameUnknownGuids"),
            report_candidates=flag("reportCandidates"),
            scan_strings=flag("scanStrings"),
            tag_calls=flag("tagCalls"),
            follow_methods=flag("followInterfaceMethods"),
            resolve_wrappers=flag("resolveWrappers"),
        )
        return cls(run, flag("showReport"), tuple(str(p) for p in paths if str(p).strip()), tuple(notes))


# --------------------------------------------------------------------------- database


_NO_BUNDLED_DATABASE = "none (bundled database unavailable)"


def _bundled_database() -> GUIDDatabase:
    try:
        return load_bundled()
    except (OSError, ParseError) as exc:  # a broken installation: keep the plugin usable with extra files
        adapter.log("error", f"the bundled GUID database could not be loaded: {exc}")
        return GUIDDatabase(source=_NO_BUNDLED_DATABASE)


class DatabaseSelection(NamedTuple):
    """The merged database, the extra files that were loaded and those skipped with the reason."""

    database: GUIDDatabase
    loaded: List[str]
    skipped: List[Tuple[str, str]]

    @property
    def complete(self) -> bool:
        """False when the bundled database or a configured extra file could not be loaded: names that came from
        the missing data must then not be retired or replaced (merging keeps the bundled database's source)."""
        return not self.skipped and self.database.source != _NO_BUNDLED_DATABASE


# Extra databases parsed in this process: path -> (st_mtime_ns, st_size, database).  Parsing one can take seconds
# (up to 32 MiB of JSON), so it is done again only when the file changed.  The cached databases are only read
# (merged_database copies the bundled one and merges them into the copy).
_EXTRA_DATABASES: Dict[str, Tuple[int, int, GUIDDatabase]] = {}
_EXTRA_LOCK = threading.Lock()


def _extra_database(path: str) -> GUIDDatabase:
    """``storage.load_database(path)``, parsed again only when the file's modification time or size changed."""
    status = os.stat(path)
    stamp = (status.st_mtime_ns, status.st_size)
    with _EXTRA_LOCK:
        cached = _EXTRA_DATABASES.get(path)
    if cached is not None and (cached[0], cached[1]) == stamp:
        return cached[2]
    database = storage.load_database(path)
    with _EXTRA_LOCK:
        _EXTRA_DATABASES[path] = (stamp[0], stamp[1], database)
    return database


def _forget_extra_database(path: str) -> None:
    with _EXTRA_LOCK:
        _EXTRA_DATABASES.pop(path, None)


def current_database(options: Optional[Options] = None) -> DatabaseSelection:
    """The bundled database merged with the configured extra files, and which files loaded or not."""
    extras = []
    loaded: List[str] = []
    skipped: List[Tuple[str, str]] = []
    for path in (options.database_paths if options else ()):
        try:
            extras.append(_extra_database(path))
            loaded.append(path)
        except (OSError, ValueError) as exc:  # ValueError: ParseError, or a path os.stat rejects (NUL byte)
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            skipped.append((path, reason))
            adapter.log("warn", f"skipping GUID database {path}: {reason}")
    return DatabaseSelection(merged_database(_bundled_database(), extras), loaded, skipped)


def _database_context(selection: DatabaseSelection) -> List[str]:
    database = selection.database
    lines = [f"Database: {database.source or 'none'} ({len(database)} GUIDs, {database.entry_count} names, "
             f"{database.property_key_count} property keys, {database.progid_count} ProgIDs)"]
    lines += [f"Extra database: {path}" for path in selection.loaded]
    lines += [f"Extra database skipped: {path} ({reason})" for path, reason in selection.skipped]
    return lines


# --------------------------------------------------------------------------- feedback


def _notify(text: str, *, error: bool = False, warning: bool = False, title: str = MENU) -> str:
    """Log ``text`` and, in the UI, show it in a message box (commands must not finish silently)."""
    adapter.log("error" if error else "warn" if warning else "info", text)
    if adapter.ui_enabled():
        adapter.show_message(title, text, error=error, warning=warning)
    return text


# --------------------------------------------------------------------------- one writer per view

# Views that a run, a removal or a GUID definition is changing now.  The plugin's per-view state is read at the
# start of such a change and stored at its end, so two of them at once on one view would lose each other's records.
_BUSY: Set[object] = set()
_BUSY_LOCK = threading.Lock()
BUSY_TEXT = f"{MENU} is already working on this view; wait for it or cancel it"


def _view_key(bv) -> object:
    """A key for the view that is the same in every callback (Python wrapper objects are not)."""
    file = getattr(bv, "file", None)
    try:
        session = getattr(file, "session_id", None) if file is not None else None
    except Exception:  # an API without session IDs
        session = None
    if isinstance(session, int) and not isinstance(session, bool):
        return ("session", session)
    return ("object", id(file) if file is not None else id(bv))


def _claim(bv) -> bool:
    """Mark the view as being changed; False when something else is changing it already."""
    key = _view_key(bv)
    with _BUSY_LOCK:
        if key in _BUSY:
            return False
        _BUSY.add(key)
        return True


def _release(bv) -> None:
    with _BUSY_LOCK:
        _BUSY.discard(_view_key(bv))


def _refuse_busy() -> None:
    _notify(BUSY_TEXT, warning=True)


# --------------------------------------------------------------------------- background task


def _view_title(bv) -> str:
    """The leaf name of the view's file, splitting on both ``/`` and ``\\`` on every OS.

    ``pathlib``/``os.path`` only split on the host's separators, so a Windows-style path
    (a database recorded on Windows, opened on Linux/macOS) would otherwise be kept whole.
    """
    path = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    name = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return name or "view"


class ResolveTask(bn.BackgroundTaskThread):
    """Run :func:`.bn_adapter.run` and show the report.  The commands claim the view before they start the task;
    the task releases it when it ends, also after an error."""

    def __init__(self, bv, title: str, functions: Optional[Sequence[object]] = None,
                 options: Optional[Options] = None, *, preview: bool = False) -> None:
        super().__init__(f"{MENU}: starting", True)
        self.bv = bv
        self.title = title
        self.functions = list(functions) if functions is not None else None
        self.options = options or Options.from_settings(bv)
        self.preview = preview
        self.result: Optional[adapter.RunResult] = None

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:
            adapter.log("error", f"{self.title} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, f"{self.title} failed: {exc}\n\nThe log has the details.", error=True)
        finally:
            _release(self.bv)

    def _set_progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _run(self) -> None:
        options = self.options
        run_options = options.run
        if self.functions is not None and not run_options.resolve_calls:
            run_options = dataclasses.replace(run_options, resolve_calls=True)  # the explicit command always does
        selection = current_database(options)
        result = adapter.run(self.bv, selection.database, run_options, functions=self.functions,
                             progress=self._set_progress, cancelled=lambda: bool(self.cancelled),
                             preview=self.preview, database_complete=selection.complete)
        self.result = result
        if result.cancelled:
            _notify(f"{self.title}: cancelled; nothing was changed", warning=True)
            return
        counts = result.summary.as_counts()
        changed = ", ".join(f"{k} {v}" for k, v in counts.items() if v) or "no changes"
        if self.preview:
            changed = "preview, nothing changed"
        adapter.log("info", f"{self.title}: {len(result.annotations)} GUIDs, {len(result.calls)} COM calls; {changed}")
        if options.show_report:
            context = _database_context(selection)
            if self.functions is not None:
                names = [str(getattr(f, "name", "?")) for f in self.functions[:5]]
                scope = "functions: " + ", ".join(names) + (" ..." if len(self.functions) > 5 else "")
            else:
                scope = "whole view"
            context.append(f"Scope: {scope}; GUID alignment {run_options.alignment}")
            if result.targets:
                context.append("Supported APIs in this view: " + adapter.api_list(result.targets))
            context.append(f"Functions analysed: {result.stats.get('functions analysed', 0)}; call sites examined: "
                           f"{result.stats.get('call sites examined', 0)}")
            arguments = dict(context=context, annotations=result.annotations, calls=result.calls,
                             candidates=result.candidates, counts=counts, strings=result.strings,
                             notes=list(options.notes) + result.notes, preview=self.preview,
                             no_calls_reason=result.no_calls_reason())
            adapter.show_report(self.bv, self.title, results_markdown(self.title, **arguments),
                                results_plaintext(self.title, **arguments))


class _CommandTask(bn.BackgroundTaskThread):
    """Run ``work(task)`` of a command in the background (with Cancel); ``text`` is what it showed.

    ``release``: the command claimed the view, and the task releases it when it ends, also after an error.
    """

    def __init__(self, bv, title: str, work: Callable[["_CommandTask"], Optional[str]], *,
                 release: bool = False) -> None:
        super().__init__(f"{MENU}: {title}", True)
        self.bv = bv
        self.title = title
        self.work = work
        self.release = release
        self.text: Optional[str] = None

    def is_cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self.text = self.work(self)
        except Exception as exc:
            adapter.log("error", f"{MENU}: {self.title} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, f"{MENU}: {self.title} failed: {exc}\n\nThe log has the details.",
                                     error=True)
        finally:
            if self.release:
                _release(self.bv)


class SearchTask(bn.BackgroundTaskThread):
    """Look ``query`` up in the database and find the GUIDs it names in the view, then show the report.

    Finding the GUIDs reads every readable segment of the view, which takes seconds for a large binary, so it
    runs here, with progress and Cancel; ``text`` is the report.
    """

    def __init__(self, bv, query: str, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: searching", True)
        self.bv = bv
        self.query = query
        self.options = options or Options.from_settings(bv)
        self.text: Optional[str] = None

    def is_cancelled(self) -> bool:
        return bool(self.cancelled)

    def _set_progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:
            adapter.log("error", f"{MENU}: search failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, f"{MENU}: search failed: {exc}\n\nThe log has the details.", error=True)

    def _run(self) -> None:
        query = self.query
        database = current_database(self.options).database
        results = database.search(query)
        wanted = {guid for guid, _info in results}
        try:
            wanted.add(GUID.from_string(query))  # a valid GUID is searched in the view even when it has no name
        except ParseError:
            pass
        occurrences = adapter.find_guid_occurrences(self.bv, wanted, database, progress=self._set_progress,
                                                    cancelled=self.is_cancelled) if self.bv else None
        if self.is_cancelled():
            _notify(f"{MENU}: search cancelled", warning=True)
            return
        text = search_markdown(query, results, database, total=database.search_count(query),
                               property_keys=database.search_property_keys(query), occurrences=occurrences)
        self.text = text
        adapter.show_report(self.bv, f"{MENU}: search", text, text)


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _start_claimed(bv, make: Callable[[], object]):
    """Claim the view, then build and start the task (which releases the view when it ends); ``None`` and a
    warning when the view is being changed already."""
    if not _claim(bv):
        _refuse_busy()
        return None
    try:
        task = make()
        task.start()  # type: ignore[attr-defined]
    except BaseException:
        _release(bv)
        raise
    return task


def resolve_view(bv) -> Optional[ResolveTask]:
    """Command: name known GUIDs in the whole view and type the results of COM calls."""
    return _start_claimed(bv, lambda: ResolveTask(bv, f"{MENU}: {_view_title(bv)}"))


def preview_view(bv) -> Optional[ResolveTask]:
    """Command: show what "Resolve GUIDs and COM Calls" would do, without changing anything."""
    return _start_claimed(bv, lambda: ResolveTask(bv, f"{MENU}: preview of {_view_title(bv)}", preview=True))


def resolve_function(bv, func) -> Optional[ResolveTask]:
    """Command: resolve the COM calls of one function (and name the GUIDs they use)."""
    return _start_claimed(bv, lambda: ResolveTask(bv, f"{MENU}: {func.name}", [func]))


def _inside_function_text(bv, address: int, action: str) -> Optional[str]:
    """Why ``action`` at ``address`` is risky (it lies inside a function), or ``None`` when it is not in code."""
    containing = adapter.functions_containing(bv, address)
    if not containing:
        return None
    name = getattr(containing[0], "name", None) or f"sub_{containing[0].start:x}"
    return (f"0x{address:x} lies inside the function {name}. {action} there turns the instruction bytes into data "
            "and breaks the disassembly of that function.")


def _inside_function_refusal(bv, address: int, action: str) -> Optional[str]:
    """``None`` when ``address`` is not in code or the user confirms; else the message that was shown."""
    text = _inside_function_text(bv, address, action)
    if text is None:
        return None
    if adapter.ui_enabled() and adapter.ask_yes_no(MENU, text + "\n\nDo it anyway?"):
        return None
    return _notify(text + " Nothing was changed.", warning=True)


def _start_holding(bv, make: Callable[[], _CommandTask]) -> _CommandTask:
    """Build and start the task of a command that has claimed the view already (the task releases it)."""
    try:
        task = make()
        task.start()
    except BaseException:
        _release(bv)
        raise
    return task


def define_guid_command(bv, address: int) -> Optional[_CommandTask]:
    """Command: type and name the 16 bytes at the cursor as a GUID (the question is asked here; loading the
    database and defining the GUID run in the background)."""
    if not _claim(bv):
        _refuse_busy()
        return None
    try:
        refused = _inside_function_refusal(bv, address, "Defining a GUID data variable") is not None
    except BaseException:
        _release(bv)
        raise
    if refused:
        _release(bv)
        return None
    return _start_holding(bv, lambda: _CommandTask(bv, "defining a GUID", functools.partial(_define_guid, address),
                                                   release=True))


def _define_guid(address: int, task: _CommandTask) -> Optional[str]:
    bv = task.bv
    selection = current_database(Options.from_settings(bv))
    result = adapter.define_guid_at(bv, address, selection.database)
    if result is None:
        _notify(f"16 bytes cannot be read at {address:#x}", warning=True)
        return None
    return _notify(result.message())


def identify_command(bv, address: int) -> _CommandTask:
    """Command: say which GUID (or property key, or GUID text) is at the cursor; changes nothing (in the
    background: the first use parses the bundled database)."""
    return _start(_CommandTask(bv, "identifying a GUID", functools.partial(_identify, address)))


def _identify(address: int, task: _CommandTask) -> str:
    selection = current_database(Options.from_settings(task.bv))
    return _notify(adapter.identify_at(task.bv, address, selection.database))


_KIND_CHOICES = ((KIND_IID, "IID: an interface"), (KIND_CLSID, "CLSID: a class"),
                 (KIND_LIBID, "LIBID: a type library"), (KIND_GUID, "other GUID: enter the full symbol, e.g. SID_MyService"))


def _user_database_path(bv, options: Options) -> Optional[str]:
    if options.database_paths:
        return options.database_paths[0]
    path = _text_or_none(bn.get_save_filename_input("New GUID database file for your names", "json",
                                                    "com-guid-names.json"))
    if path is None:
        return None
    settings = bn.Settings()
    try:
        settings.set_string_list(_key("databasePaths"), [path], None, bn.SettingsScope.SettingsUserScope)
    except Exception as exc:
        adapter.log("warn", f"could not add {path} to the setting {_key('databasePaths')}: {exc}")
    return path


def _text_or_none(value: object) -> Optional[str]:
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    text = str(value).strip() if value is not None else ""
    return text or None


def name_guid_command(bv, address: int) -> Optional[_CommandTask]:
    """Command: name the GUID at the cursor and save the name in the first configured extra database (the
    questions are asked here; loading, saving and defining run in the background)."""
    if not _claim(bv):
        _refuse_busy()
        return None
    try:
        work = _name_guid(bv, address)
    except BaseException:
        _release(bv)
        raise
    if work is None:
        _release(bv)
        return None
    return _start_holding(bv, lambda: _CommandTask(bv, "saving a GUID name", work, release=True))


def _exceeds_database_limits(database: GUIDDatabase, compress: bool) -> bool:
    """True when the loader would refuse ``database`` once saved (too many names, or a file or document larger
    than the limits), so that saving it would make every name in it disappear from later runs."""
    limit = core_database.MAX_DOCUMENT_BYTES
    if database.entry_count > core_database.MAX_ENTRIES or len(database.to_bytes(compress=False)) > limit:
        return True
    return compress and len(database.to_bytes(compress=True)) > limit


def _name_guid(bv, address: int) -> Optional[Callable[[_CommandTask], Optional[str]]]:
    """Ask what to save; the work that saves it (``None`` when nothing is to be saved)."""
    guid = adapter.read_guid(bv, address)
    if guid is None:
        _notify(f"16 bytes cannot be read at {address:#x}", warning=True)
        return None
    options = Options.from_settings(bv)
    choice = adapter.ask_choice(f"What does {guid} identify?", f"{MENU}: name GUID",
                                [label for _kind, label in _KIND_CHOICES])
    if choice is None:
        return None
    kind = _KIND_CHOICES[choice][0]
    name = adapter.ask_text("Name (IID_, CLSID_ and LIBID_ prefixes are optional)", f"{MENU}: name {guid}")
    if name is None:
        return None
    try:
        info = adapter.guid_info_from_input(kind, name)
    except ValueError as exc:
        _notify(f"Not saved: {exc}", error=True)
        return None
    path = _user_database_path(bv, options)
    if path is None:
        return None
    risk = _inside_function_text(bv, address, "Defining a GUID data variable")
    define = risk is None or (adapter.ui_enabled() and adapter.ask_yes_no(
        MENU, f"{guid} will be saved as {info.symbol} in {path}.\n\n{risk}\n\nDefine the GUID there anyway?"))
    return functools.partial(_save_guid_name, guid, info, path, address, risk, define)


def _save_guid_name(guid: GUID, info: GUIDInfo, path: str, address: int, risk: Optional[str], define: bool,
                    task: _CommandTask) -> str:
    bv = task.bv
    try:
        database = storage.load_database(path) if os.path.exists(path) else GUIDDatabase(source=USER_DATABASE_SOURCE)
    except (OSError, ParseError) as exc:
        return _notify(f"Not saved: {path} is not a GUID database the plugin can extend ({exc}); it was left "
                       "unchanged.", error=True)
    database.add(guid, info, first=True)
    compress = path.lower().endswith(".gz")
    if _exceeds_database_limits(database, compress):
        return _notify(f"Not saved: {path} would exceed the GUID database limits; it was left unchanged.", error=True)
    try:
        storage.save_database(database, path, compress=compress)
    except OSError as exc:
        return _notify(f"Not saved: {path} could not be written ({exc}) (an unfinished .tmp-*.part file may remain "
                       "next to it)", error=True)
    _forget_extra_database(path)
    text = f"Saved {guid} as {info.symbol} in {path}."
    if not define:
        return _notify(f"{text} The GUID was not defined at 0x{address:x}: {risk} Define GUID Here can still do "
                       "it.", warning=True)
    selection = current_database(Options.from_settings(bv))
    result = adapter.define_guid_at(bv, address, selection.database)
    if result is not None:
        text += " " + result.message()
    return _notify(text)


def _start(task: _CommandTask) -> _CommandTask:
    task.start()
    return task


def define_interfaces_command(bv) -> Optional[_CommandTask]:
    """Command: define the common interface types that the view lacks (in the background: the first use parses
    the bundled interface catalog, and Binary Ninja parses the C definitions)."""
    return _start_claimed(bv, lambda: _CommandTask(bv, "defining interface types", _define_interfaces,
                                                   release=True))


def _define_interfaces(task: _CommandTask) -> str:
    defined, present, failed = adapter.define_interfaces(task.bv, COMMON_INTERFACES)
    text = f"defined: {', '.join(defined) or 'none'}; already present: {', '.join(present) or 'none'}"
    if failed:
        text += f"; failed: {', '.join(failed)}"
    return _notify(text, warning=bool(failed))


def _interface_for_query(query: str) -> Tuple[Optional[str], List[str]]:
    if query in KNOWN_VTABLES:
        return query, []
    try:
        guid = GUID.from_string(query)
    except ParseError:
        guid = None
    if guid is not None:
        return KNOWN_VTABLES.name_for_iid(guid), []
    lowered = query.lower()
    if lowered.startswith("iid_"):
        lowered = lowered[4:]
    exact = [name for name in KNOWN_VTABLES if name.lower() == lowered]
    if exact:
        return exact[0], []
    similar = sorted((name for name in KNOWN_VTABLES if lowered in name.lower()), key=lambda n: (len(n), n))
    return None, similar[:10]


def define_interface_command(bv) -> Optional[_CommandTask]:
    """Command: define one interface type (by name or IID) with its vtable (asked here, defined in the
    background)."""
    query = adapter.ask_text("Interface name (IWbemServices) or IID", f"{MENU}: define interface type")
    if query is None:
        return None
    return _start_claimed(bv, lambda: _CommandTask(bv, "defining an interface type",
                                                   functools.partial(_define_interface, query), release=True))


def _define_interface(query: str, task: _CommandTask) -> str:
    name, similar = _interface_for_query(query)
    if name is None:
        hint = f" Similar names: {', '.join(similar)}." if similar else ""
        return _notify(f"No interface named {query} is bundled.{hint}", warning=True)
    defined, present, failed = adapter.define_interfaces(task.bv, [name])
    if failed:
        return _notify(f"{name} could not be defined: {failed[0]}", error=True)
    vtable = KNOWN_VTABLES[name]
    if present:
        return _notify(f"{name} already exists in this view; nothing was changed.")
    return _notify(f"Defined {name} with its {len(vtable.methods)} methods.")


def search_command(bv) -> Optional[SearchTask]:
    """Command: look a GUID, a name or part of a name up in the database (and find the GUIDs in the view).

    The query is asked here; the search and the scan of the view run in a :class:`SearchTask`.
    """
    query = adapter.ask_text("GUID, name or part of a name", f"{MENU}: search")
    if query is None:
        return None
    task = SearchTask(bv, query, Options.from_settings(bv))
    task.start()
    return task


def database_command(bv) -> _CommandTask:
    """Command: summarise the bundled and configured databases (in the background: the first use parses the
    bundled catalogs)."""
    return _start(_CommandTask(bv, "database summary", _database_summary))


def _database_summary(task: _CommandTask) -> str:
    bv = task.bv
    selection = current_database(Options.from_settings(bv))
    details = [f"Interfaces with vtables: {len(KNOWN_VTABLES)}", f"APIs with argument roles: {len(API_SPECS)}"]
    for what, error in (("interface database", KNOWN_VTABLES.error), ("API database", API_SPECS.error)):
        if error:
            details.append(f"The bundled {what} could not be loaded: {error}")
    text = database_markdown(selection.database, selection.loaded, selection.skipped, details)
    adapter.show_report(bv, f"{MENU}: database", text, text)
    return text


def remove_command(bv) -> Optional[_CommandTask]:
    """Command: remove the symbols, data variables, comments, variable types and tags the plugin created.

    The question is asked here; the removal runs in the background and can be cancelled (it is one undo step,
    so a cancelled removal changes nothing).
    """
    if adapter.ui_enabled() and not adapter.ask_yes_no(
            MENU, "Remove every symbol, data variable, comment, variable name and type and tag that COM GUID Resolver "
                  "created in this view? Names and types you set yourself are kept, and so are the interface types "
                  "it defined (other annotations may use them). This is one undo step."):
        return None
    return _start_claimed(bv, lambda: _CommandTask(bv, "removing annotations", _remove, release=True))


def _remove(task: _CommandTask) -> str:
    summary = adapter.remove_annotations(task.bv, cancelled=task.is_cancelled)
    if summary.cancelled:
        return _notify(f"Remove {MENU} Annotations: cancelled; nothing was changed.", warning=True)
    return _notify(f"COM GUID Resolver annotations: {summary.as_text()}.")


def _has_view(bv) -> bool:
    return bv is not None


def _has_function(bv, func) -> bool:
    return bv is not None and func is not None


def _has_address(bv, address) -> bool:
    return bv is not None and isinstance(address, int) and not isinstance(address, bool)


def _can_read_guid(bv, address) -> bool:
    return _has_address(bv, address) and adapter.read_guid(bv, address) is not None


COMMANDS = (
    ("register", "Resolve GUIDs and COM Calls",
     "Name known COM GUIDs and type the interface pointers of COM calls in the whole view (one undo step)",
     resolve_view, _has_view),
    ("register", "Preview GUIDs and COM Calls (No Changes)",
     "Show the report of a whole-view run without changing anything",
     preview_view, _has_view),
    ("register_for_function", "Resolve COM Calls in Current Function",
     "Type the interface pointers of the COM calls in this function and name the GUIDs they use",
     resolve_function, _has_function),
    ("register_for_address", "Identify GUID Here",
     "Show which GUID, property key or GUID text is at this address (changes nothing)",
     identify_command, _has_address),
    ("register_for_address", "Define GUID Here",
     "Type the 16 bytes at this address as a GUID and name it from the GUID database",
     define_guid_command, _can_read_guid),
    ("register_for_address", "Name GUID Here...",
     "Give the GUID at this address a name and save it in your extra GUID database",
     name_guid_command, _can_read_guid),
    ("register", "Define Common Interface Types",
     "Define " + ", ".join(COMMON_INTERFACES[:6]) + " and other common interfaces with their vtables",
     define_interfaces_command, _has_view),
    ("register", "Define Interface Type...",
     "Define one of the bundled COM interfaces (by name or IID) with its vtable",
     define_interface_command, _has_view),
    ("register", "Search GUID Database...",
     "Look up a GUID, a name or part of a name in the GUID database and find it in this view",
     search_command, _has_view),
    ("register", "Show GUID Database Summary",
     "Show the source and size of the bundled and configured GUID databases",
     database_command, _has_view),
    ("register", "Remove COM GUID Resolver Annotations",
     "Remove the symbols, comments, variable types and tags that earlier runs created (one undo step)",
     remove_command, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
