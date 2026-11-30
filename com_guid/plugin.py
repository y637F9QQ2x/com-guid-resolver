"""Plugin registration (settings, commands) and the command implementations."""

from __future__ import annotations

import dataclasses
import functools
import json
import os
import traceback
from dataclasses import dataclass
from typing import Callable, List, NamedTuple, Optional, Sequence, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.comcalls import API_SPECS
from .core.database import KIND_CLSID, KIND_GUID, KIND_IID, KIND_LIBID, GUIDDatabase, load_bundled, merged_database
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


def _bundled_database() -> GUIDDatabase:
    try:
        return load_bundled()
    except (OSError, ParseError) as exc:  # a broken installation: keep the plugin usable with extra files
        adapter.log("error", f"the bundled GUID database could not be loaded: {exc}")
        return GUIDDatabase(source="none (bundled database unavailable)")


class DatabaseSelection(NamedTuple):
    """The merged database, the extra files that were loaded and those skipped with the reason."""

    database: GUIDDatabase
    loaded: List[str]
    skipped: List[Tuple[str, str]]


def current_database(options: Optional[Options] = None) -> DatabaseSelection:
    """The bundled database merged with the configured extra files, and which files loaded or not."""
    extras = []
    loaded: List[str] = []
    skipped: List[Tuple[str, str]] = []
    for path in (options.database_paths if options else ()):
        try:
            extras.append(GUIDDatabase.load(path))
            loaded.append(path)
        except (OSError, ParseError) as exc:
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
    """Run :func:`.bn_adapter.run` and show the report."""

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
                             preview=self.preview)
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


def resolve_view(bv) -> ResolveTask:
    """Command: name known GUIDs in the whole view and type the results of COM calls."""
    task = ResolveTask(bv, f"{MENU}: {_view_title(bv)}")
    task.start()
    return task


def preview_view(bv) -> ResolveTask:
    """Command: show what "Resolve GUIDs and COM Calls" would do, without changing anything."""
    task = ResolveTask(bv, f"{MENU}: preview of {_view_title(bv)}", preview=True)
    task.start()
    return task


def resolve_function(bv, func) -> ResolveTask:
    """Command: resolve the COM calls of one function (and name the GUIDs they use)."""
    task = ResolveTask(bv, f"{MENU}: {func.name}", [func])
    task.start()
    return task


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


def define_guid_command(bv, address: int) -> Optional[str]:
    """Command: type and name the 16 bytes at the cursor as a GUID."""
    if _inside_function_refusal(bv, address, "Defining a GUID data variable") is not None:
        return None
    selection = current_database(Options.from_settings(bv))
    result = adapter.define_guid_at(bv, address, selection.database)
    if result is None:
        _notify(f"16 bytes cannot be read at {address:#x}", warning=True)
        return None
    return _notify(result.message())


def identify_command(bv, address: int) -> str:
    """Command: say which GUID (or property key, or GUID text) is at the cursor; changes nothing."""
    selection = current_database(Options.from_settings(bv))
    return _notify(adapter.identify_at(bv, address, selection.database))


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


def name_guid_command(bv, address: int) -> Optional[str]:
    """Command: name the GUID at the cursor and save the name in the first configured extra database."""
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
        return _notify(f"Not saved: {exc}", error=True)
    path = _user_database_path(bv, options)
    if path is None:
        return None
    try:
        database = GUIDDatabase.load(path) if os.path.exists(path) else GUIDDatabase(source=USER_DATABASE_SOURCE)
    except (OSError, ParseError) as exc:
        return _notify(f"Not saved: {path} is not a GUID database the plugin can extend ({exc}); it was left "
                       "unchanged.", error=True)
    database.add(guid, info, first=True)
    try:
        database.save(path)
    except OSError as exc:
        return _notify(f"Not saved: {path} could not be written ({exc})", error=True)
    text = f"Saved {guid} as {info.symbol} in {path}."
    risk = _inside_function_text(bv, address, "Defining a GUID data variable")
    if risk is not None and not (adapter.ui_enabled() and adapter.ask_yes_no(
            MENU, f"{text}\n\n{risk}\n\nDefine the GUID there anyway?")):
        return _notify(f"{text} The GUID was not defined at 0x{address:x}: {risk} Define GUID Here can still do "
                       "it.", warning=True)
    selection = current_database(Options.from_settings(bv))
    result = adapter.define_guid_at(bv, address, selection.database)
    if result is not None:
        text += " " + result.message()
    return _notify(text)


def define_interfaces_command(bv) -> str:
    """Command: define the common interface types that the view lacks."""
    defined, present, failed = adapter.define_interfaces(bv, COMMON_INTERFACES)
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


def define_interface_command(bv) -> Optional[str]:
    """Command: define one interface type (by name or IID) with its vtable."""
    query = adapter.ask_text("Interface name (IWbemServices) or IID", f"{MENU}: define interface type")
    if query is None:
        return None
    name, similar = _interface_for_query(query)
    if name is None:
        hint = f" Similar names: {', '.join(similar)}." if similar else ""
        return _notify(f"No interface named {query} is bundled.{hint}", warning=True)
    defined, present, failed = adapter.define_interfaces(bv, [name])
    if failed:
        return _notify(f"{name} could not be defined: {failed[0]}", error=True)
    vtable = KNOWN_VTABLES[name]
    if present:
        return _notify(f"{name} already exists in this view; nothing was changed.")
    return _notify(f"Defined {name} with its {len(vtable.methods)} methods.")


def search_command(bv) -> Optional[str]:
    """Command: look a GUID, a name or part of a name up in the database (and find the GUIDs in the view)."""
    query = adapter.ask_text("GUID, name or part of a name", f"{MENU}: search")
    if query is None:
        return None
    database = current_database(Options.from_settings(bv)).database
    results = database.search(query)
    wanted = {guid for guid, _info in results}
    try:
        wanted.add(GUID.from_string(query))  # a valid GUID is searched in the view even when it has no name
    except ParseError:
        pass
    occurrences = adapter.find_guid_occurrences(bv, wanted, database) if bv else None
    text = search_markdown(query, results, database, total=database.search_count(query),
                           property_keys=database.search_property_keys(query), occurrences=occurrences)
    adapter.show_report(bv, f"{MENU}: search", text, text)
    return text


def database_command(bv) -> str:
    """Command: summarise the bundled and configured databases."""
    selection = current_database(Options.from_settings(bv))
    details = [f"Interfaces with vtables: {len(KNOWN_VTABLES)}", f"APIs with argument roles: {len(API_SPECS)}"]
    for what, error in (("interface database", KNOWN_VTABLES.error), ("API database", API_SPECS.error)):
        if error:
            details.append(f"The bundled {what} could not be loaded: {error}")
    text = database_markdown(selection.database, selection.loaded, selection.skipped, details)
    adapter.show_report(bv, f"{MENU}: database", text, text)
    return text


def remove_command(bv) -> Optional[str]:
    """Command: remove the symbols, data variables, comments, variable types and tags the plugin created."""
    if adapter.ui_enabled() and not adapter.ask_yes_no(
            MENU, "Remove every symbol, data variable, comment, variable name and type and tag that COM GUID Resolver "
                  "created in this view? Names and types you set yourself are kept, and so are the interface types "
                  "it defined (other annotations may use them). This is one undo step."):
        return None
    summary = adapter.remove_annotations(bv)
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
