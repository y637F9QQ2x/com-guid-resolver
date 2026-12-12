"""Offline stand-in for the parts of the Binary Ninja Python API that the plugin uses (tests only).

Signatures follow the real API (checked against Binary Ninja 6.0's Python
sources by ``tests/test_bn_api_conformance.py``), so wrong argument lists fail
here as they would in the product.  Module-level lists record what the plugin
did; ``_reset_all()`` clears all shared state between tests.

``BinaryView.parse_types_from_string`` contains a small, strict C parser for
the declarations the plugin generates: every type name must be a built-in, a
type of the view, its platform or type libraries, or declared earlier in the
same text, as Binary Ninja's own parser requires.

The names, signatures and enum values mirror the public Binary Ninja Python
API (Vector 35 Inc.; its API repository is MIT-licensed), because the plugin
must call that API exactly; the enum values are those of the API's
``enums.py`` and are checked against it by the conformance test.  Everything
else in this stand-in is written for these tests.
"""

from __future__ import annotations

import copy
import enum
import json
import re
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------- enums (public API values, see above)


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class MediumLevelILOperation(enum.IntEnum):
    MLIL_NOP = 0
    MLIL_SET_VAR = 1
    MLIL_SET_VAR_FIELD = 2
    MLIL_LOAD = 6
    MLIL_LOAD_STRUCT = 7
    MLIL_STORE = 8
    MLIL_VAR = 10
    MLIL_VAR_FIELD = 11
    MLIL_ADDRESS_OF = 13
    MLIL_ADDRESS_OF_FIELD = 14
    MLIL_CONST = 17
    MLIL_CONST_PTR = 19
    MLIL_EXTERN_PTR = 20
    MLIL_IMPORT = 22
    MLIL_ADD = 23
    MLIL_SUB = 25
    MLIL_CALL = 56
    MLIL_CALL_UNTYPED = 57
    MLIL_RET = 64
    MLIL_IF = 66
    MLIL_CMP_E = 68
    MLIL_CMP_NE = 69
    MLIL_TAILCALL = 83
    MLIL_TAILCALL_UNTYPED = 84
    MLIL_VAR_SSA = 119
    MLIL_VAR_ALIASED = 121
    MLIL_LOAD_SSA = 139
    MLIL_LOAD_STRUCT_SSA = 140


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2
    CompositeReturnValueSourceType = 3
    CompositeParameterSourceType = 4


class StringType(enum.IntEnum):
    AsciiString = 0
    Utf16String = 1
    Utf32String = 2
    Utf8String = 3


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def _reset_all() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings shared by all instances (like the real default instance)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        if props["type"] == "array" and props.get("elementType") not in ("string",):
            raise ValueError(f"array setting {key} needs elementType string")
        if "enum" in props:
            if props["type"] != "string" or props.get("default") not in props["enum"]:
                raise ValueError(f"enum setting {key} must be a string setting whose default is in the enum")
            if "enumDescriptions" in props and len(props["enumDescriptions"]) != len(props["enum"]):
                raise ValueError(f"enum setting {key} needs one description per value")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, resource, "number"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._get(key, resource, "array") or [])

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_double(self, key: str, value: float, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value), resource, "number")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")

    def set_string_list(self, key: str, value: Sequence[str], resource: Any = None,
                        scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value), resource, "array")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def get_text_line_input(prompt, title):
    return _answer("get_text_line_input", (prompt, title))


def get_choice_input(prompt, title, choices):
    return _answer("get_choice_input", (prompt, title, list(choices)))


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("get_open_filename_input", (prompt, ext))


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def show_message_box(title, text, buttons=MessageBoxButtonSet.OKButtonSet, icon=MessageBoxIcon.InformationIcon):
    MESSAGES.append((title, text, buttons, icon))
    if buttons != MessageBoxButtonSet.OKButtonSet:
        return _answer("show_message_box", (title, text), MessageBoxButtonResult.NoButton)
    return MessageBoxButtonResult.OKButton


def show_markdown_report(title, contents, plaintext=""):
    REPORTS.append((None, title, contents, plaintext))


def show_plain_text_report(title, contents):
    REPORTS.append((None, title, contents, contents))


# --------------------------------------------------------------------------- types and the C parser


class QualifiedName:
    def __init__(self, name: Any = "") -> None:
        self.name = str(name)

    def __str__(self) -> str:
        return self.name

    def __repr__(self) -> str:
        return f"QualifiedName({self.name!r})"

    def __eq__(self, other: object) -> bool:
        return str(other) == self.name if isinstance(other, (QualifiedName, str)) else NotImplemented

    def __hash__(self) -> int:
        return hash(self.name)


class Type:
    """A parsed type: ``kind`` is builtin, named, pointer, array, struct, typedef or function."""

    def __init__(self, kind: str, text: str, *, target: Optional["Type"] = None,
                 members: Sequence[Tuple[str, "Type"]] = (), name: str = "", params: Sequence["Type"] = (),
                 calling_convention: Optional[str] = None) -> None:
        self.kind = kind
        self.text = text
        self.target = target
        self.members = list(members)
        self.name = name
        self.params = list(params)
        self.calling_convention = calling_convention

    def immutable_copy(self) -> "Type":
        return self

    @staticmethod
    def array(type: "Type", count: int) -> "Type":
        if not isinstance(type, Type) or not isinstance(count, int) or count <= 0:
            raise ValueError("array needs a Type and a positive count")
        return Type("array", f"{type.text}[{count}]", target=type)

    @property
    def member_names(self) -> List[str]:
        return [name for name, _type in self.members]

    def __str__(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return f"<type: {self.text}>"


class BasicTypeParserResult:
    def __init__(self, types: Dict[QualifiedName, Type], variables: Dict[QualifiedName, Type],
                 functions: Dict[QualifiedName, Type]) -> None:
        self.types = types
        self.variables = variables
        self.functions = functions


BUILTIN_TYPES = frozenset({"void", "char", "int", "short", "long", "unsigned", "signed", "float", "double", "bool",
                           "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
                           "wchar16", "wchar32", "size_t"})
CALLING_CONVENTIONS = frozenset({"__stdcall", "__cdecl", "__fastcall", "__thiscall"})
_TOKEN = re.compile(r"\s+|//[^\n]*|/\*.*?\*/|(?P<tok>0[xX][0-9A-Fa-f]+|\d+|[A-Za-z_][A-Za-z0-9_]*|[{}()\[\];,*])",
                    re.S)
_PRAGMA = re.compile(r"[ \t]*#[ \t]*pragma[ \t]+pack[ \t]*\((?:[ \t]*push[ \t]*,[ \t]*(1|2|4|8|16)|[ \t]*pop)[ \t]*\)[ \t]*$")


def _strip_pragmas(text: str) -> str:
    """Accept ``#pragma pack(push, N)`` / ``#pragma pack(pop)`` lines (Binary Ninja's clang parser does); reject
    every other preprocessor line, which the plugin never writes."""
    lines = []
    depth = 0
    for line in text.split("\n"):
        if line.lstrip().startswith("#"):
            match = _PRAGMA.match(line)
            if match is None:
                raise SyntaxError(f"unsupported preprocessor line {line.strip()!r}")
            depth += 1 if match.group(1) else -1
            if depth < 0:
                raise SyntaxError("#pragma pack(pop) without push")
            lines.append("")
        else:
            lines.append(line)
    if depth:
        raise SyntaxError("#pragma pack(push) without pop")
    return "\n".join(lines)


def _tokenize(text: str) -> List[str]:
    tokens: List[str] = []
    position = 0
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None:
            raise SyntaxError(f"unexpected character {text[position]!r} at offset {position}")
        if match.group("tok"):
            tokens.append(match.group("tok"))
        position = match.end()
    return tokens


class _Parser:
    def __init__(self, text: str, known: Callable[[str], bool]) -> None:
        self.tokens = _tokenize(_strip_pragmas(text))
        self.position = 0
        self.known = known
        self.typedefs: Dict[str, Type] = {}
        self.tags: Dict[str, Optional[Type]] = {}  # struct/union tag -> definition (None while only declared)
        self.kinds: Dict[str, str] = {}  # tag -> "struct" or "union"
        self.order: List[str] = []

    def peek(self, offset: int = 0) -> Optional[str]:
        index = self.position + offset
        return self.tokens[index] if index < len(self.tokens) else None

    def take(self, expected: Optional[str] = None) -> str:
        token = self.peek()
        if token is None:
            raise SyntaxError("unexpected end of input")
        if expected is not None and token != expected:
            raise SyntaxError(f"expected {expected!r}, found {token!r}")
        self.position += 1
        return token

    def identifier(self) -> str:
        token = self.take()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            raise SyntaxError(f"expected an identifier, found {token!r}")
        return token

    def base_type(self) -> Type:
        if self.peek() == "const":
            self.take()
        if self.peek() in ("struct", "union"):
            keyword = self.take()
            tag = self.identifier()
            if tag not in self.tags and not self.known(tag):
                raise SyntaxError(f"{keyword} {tag} is used before it is declared")
            if self.kinds.get(tag, keyword) != keyword:
                raise SyntaxError(f"{tag} was declared as {self.kinds[tag]}, not {keyword}")
            base = Type("named", f"{keyword} {tag}", name=tag)
        else:
            name = self.identifier()
            if name in BUILTIN_TYPES:
                base = Type("builtin", name, name=name)
            elif name in self.typedefs or self.known(name):
                base = Type("named", name, name=name)
            else:
                raise SyntaxError(f"unknown type name '{name}'")
        if self.peek() == "const":
            self.take()
        while self.peek() == "*":
            self.take()
            base = Type("pointer", base.text + "*", target=base)
            if self.peek() == "const":
                self.take()
        return base

    def member(self) -> Tuple[str, Type]:
        base = self.base_type()
        if self.peek() == "(":  # function pointer: RET (CC *NAME)(PARAMS)
            self.take("(")
            convention = None
            if self.peek() in CALLING_CONVENTIONS:
                convention = self.take()
            self.take("*")
            name = self.identifier()
            self.take(")")
            params = self.parameters()
            function = Type("function", f"{base.text} ({convention or ''})(...)", target=base, params=params,
                            calling_convention=convention)
            return name, Type("pointer", f"{function.text}*", target=function)
        name = self.identifier()
        if self.peek() == "[":
            self.take("[")
            count = self.take()
            if not re.fullmatch(r"0[xX][0-9A-Fa-f]+|\d+", count):
                raise SyntaxError(f"bad array size {count!r}")
            self.take("]")
            base = Type("array", f"{base.text}[{count}]", target=base)
        return name, base

    def parameters(self) -> List[Type]:
        self.take("(")
        params: List[Type] = []
        if self.peek() == ")":
            self.take(")")
            return params
        while True:
            param = self.base_type()
            if self.peek() not in (",", ")"):
                self.identifier()
            params.append(param)
            token = self.take()
            if token == ")":
                return params
            if token != ",":
                raise SyntaxError(f"expected ',' or ')', found {token!r}")

    def declaration(self) -> None:
        token = self.peek()
        if token == "typedef":
            self.take()
            base = self.base_type()
            name = self.identifier()
            self.take(";")
            if name in self.typedefs or name in BUILTIN_TYPES or self.known(name):
                raise SyntaxError(f"redefinition of '{name}'")
            self.typedefs[name] = Type("typedef", f"typedef {base.text} {name}", target=base, name=name)
            self.order.append(name)
            return
        if token in ("struct", "union"):
            keyword = self.take()
            tag = self.identifier()
            if self.kinds.setdefault(tag, keyword) != keyword:
                raise SyntaxError(f"{tag} was declared as {self.kinds[tag]}, not {keyword}")
            if self.peek() == ";":
                self.take()
                self.tags.setdefault(tag, None)
                return
            self.take("{")
            self.tags.setdefault(tag, None)
            members: List[Tuple[str, Type]] = []
            while self.peek() != "}":
                members.append(self.member())
                self.take(";")
            self.take("}")
            self.take(";")
            if self.tags.get(tag) is not None or self.known(tag):
                raise SyntaxError(f"redefinition of '{keyword} {tag}'")
            names = [name for name, _type in members]
            if len(names) != len(set(names)):
                raise SyntaxError(f"duplicate member in {keyword} {tag}")
            if not members:
                raise SyntaxError(f"empty {keyword} {tag}")
            self.tags[tag] = Type(keyword, f"{keyword} {tag}", members=members, name=tag)
            self.order.append(tag)
            return
        raise SyntaxError(f"unexpected token {token!r}")

    def parse(self) -> Dict[QualifiedName, Type]:
        while self.peek() is not None:
            self.declaration()
        result: Dict[QualifiedName, Type] = {}
        for name in self.order:
            value = self.typedefs.get(name) or self.tags.get(name)
            if value is not None:
                result[QualifiedName(name)] = value
        return result


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str, address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


WINDOWS_PLATFORM_TYPES = ("GUID", "_GUID", "IID", "CLSID", "HRESULT", "ULONG", "LONG", "DWORD", "UINT", "LCID",
                          "DISPID", "WORD", "BOOL", "VARIANT_BOOL", "BSTR", "LPOLESTR", "LPWSTR", "LPCWSTR",
                          "VARIANT", "tagVARIANT", "DISPPARAMS", "tagDISPPARAMS", "EXCEPINFO", "tagEXCEPINFO")


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None, types: Sequence[str] = ()) -> None:
        self.name = name
        self.arch = arch
        self._types = {type_name: Type("named", type_name, name=type_name) for type_name in types}

    @classmethod
    def windows(cls, arch: Optional[Architecture] = None) -> "Platform":
        """Like Binary Ninja's windows platforms: Windows SDK types, but no REFIID and no COM interfaces."""
        return cls(f"windows-{arch.name if arch else 'x86_64'}", arch, WINDOWS_PLATFORM_TYPES)

    @property
    def types(self) -> Dict[QualifiedName, Type]:
        return {QualifiedName(k): v for k, v in self._types.items()}

    def get_type_by_name(self, name):
        return self._types.get(str(name))


class Symbol:
    def __init__(self, sym_type, addr, short_name, full_name=None, raw_name=None, binding=None, namespace=None,
                 ordinal=0):
        self.type = sym_type
        self.address = addr
        self.name = short_name
        self.short_name = short_name
        self.full_name = full_name or short_name
        self.raw_name = raw_name or short_name
        self.auto = False

    def __repr__(self) -> str:
        return f"<{SymbolType(self.type).name}: {self.name} @ {self.address:#x}{' (auto)' if self.auto else ''}>"


def auto_symbol(sym_type: SymbolType, addr: int, name: str, raw_name: Optional[str] = None) -> Symbol:
    """Test helper (not part of the real API): a symbol created by analysis or a loader."""
    symbol = Symbol(sym_type, addr, name, raw_name=raw_name)
    symbol.auto = True
    return symbol


class Segment:
    def __init__(self, start: int, end: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable) -> None:
        self.start = start
        self.end = end
        self.flags = int(flags)

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)


class Section:
    def __init__(self, name: str, start: int, end: int,
                 semantics: SectionSemantics = SectionSemantics.ReadOnlyDataSectionSemantics) -> None:
        self.name = name
        self.start = start
        self.end = end
        self.semantics = semantics

    @property
    def length(self) -> int:
        return self.end - self.start


_SESSION_IDS = iter(range(1, 1 << 62))


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.session_id = next(_SESSION_IDS)  # unique per open file, as in Binary Ninja


class RegisterValue:
    def __init__(self, type: RegisterValueType = RegisterValueType.UndeterminedValue, value: int = 0) -> None:
        self.type = type
        self.value = value


class MediumLevelILInstruction:
    """Generic MLIL expression: ``operation`` plus the operands the real classes expose as properties.

    ``instr_index`` and ``il_basic_block`` are set for the top-level instruction and all its sub-expressions
    when a function receives its instructions (as in Binary Ninja, sub-expressions report the index of the
    instruction they belong to).
    """

    def __init__(self, operation: MediumLevelILOperation, *, address: int = 0,
                 value: Optional[RegisterValue] = None, size: int = 8, **operands: Any) -> None:
        self.operation = operation
        self.address = address
        self._value = value or RegisterValue()
        self._size = size
        self.instr_index = 0
        self._block: Optional["MediumLevelILBasicBlock"] = None
        for name, operand in operands.items():
            setattr(self, name, operand)

    @property
    def value(self) -> RegisterValue:
        return self._value

    @property
    def size(self) -> int:
        return self._size

    @property
    def il_basic_block(self) -> Optional["MediumLevelILBasicBlock"]:
        return self._block

    def operands_tree(self) -> Iterator["MediumLevelILInstruction"]:
        """Test helper (not part of the real API): this expression and every sub-expression."""
        yield self
        for value in list(vars(self).values()):
            items = value if isinstance(value, list) else [value]
            for item in items:
                if isinstance(item, MediumLevelILInstruction):
                    yield from item.operands_tree()

    def __repr__(self) -> str:
        return f"<mlil {self.operation.name} @ {self.address:#x}>"


class MediumLevelILBasicBlock:
    def __init__(self, start: int, end: int, immediate_dominator: Optional["MediumLevelILBasicBlock"] = None) -> None:
        self.start = start
        self.end = end
        self.immediate_dominator = immediate_dominator

    @property
    def dominators(self) -> List["MediumLevelILBasicBlock"]:
        chain = []
        block: Optional[MediumLevelILBasicBlock] = self
        while block is not None:
            chain.append(block)
            block = block.immediate_dominator
        return chain

    def __repr__(self) -> str:
        return f"<mlil block {self.start}-{self.end}>"


_SET_OPERATIONS = (MediumLevelILOperation.MLIL_SET_VAR, MediumLevelILOperation.MLIL_SET_VAR_FIELD)
_CALLS = (MediumLevelILOperation.MLIL_CALL, MediumLevelILOperation.MLIL_TAILCALL,
          MediumLevelILOperation.MLIL_CALL_UNTYPED, MediumLevelILOperation.MLIL_TAILCALL_UNTYPED)


class MediumLevelILFunction:
    def __init__(self, instructions: Sequence[MediumLevelILInstruction] = (),
                 blocks: Optional[Sequence[Tuple[int, int, Optional[int]]]] = None) -> None:
        self._instructions = list(instructions)
        spans = blocks if blocks is not None else [(0, len(self._instructions), None)]
        self._blocks: List[MediumLevelILBasicBlock] = []
        for start, end, dominator in spans:
            idom = self._blocks[dominator] if dominator is not None else None
            self._blocks.append(MediumLevelILBasicBlock(start, end, idom))
        for index, instr in enumerate(self._instructions):
            block = next((b for b in self._blocks if b.start <= index < b.end), None)
            for expr in instr.operands_tree():
                expr.instr_index = index
                expr._block = block

    @property
    def instructions(self) -> Iterator[MediumLevelILInstruction]:
        yield from self._instructions

    @property
    def basic_blocks(self) -> List[MediumLevelILBasicBlock]:
        return list(self._blocks)

    def __getitem__(self, i) -> MediumLevelILInstruction:
        return self._instructions[i]

    def __len__(self) -> int:
        return len(self._instructions)

    def get_var_definitions(self, var) -> List[MediumLevelILInstruction]:
        found = []
        for instr in self._instructions:
            if instr.operation in _SET_OPERATIONS and getattr(instr, "dest", None) == var:
                found.append(instr)
            elif instr.operation in _CALLS and var in (getattr(instr, "output", None) or []):
                found.append(instr)
        return found


class Variable:
    def __init__(self, function: "Function", name: str, identifier: int, var_type: Optional[Type] = None,
                 storage: Optional[int] = None) -> None:
        self._function = function
        self._name = name
        self.identifier = identifier
        self._type = var_type
        self.storage = storage if storage is not None else identifier
        self._source_type = (VariableSourceType.StackVariableSourceType if storage is not None else
                             VariableSourceType.RegisterVariableSourceType)

    @property
    def source_type(self) -> VariableSourceType:
        return self._source_type

    @property
    def name(self) -> str:
        user = self._function.user_vars.get(self.identifier)
        return user[1] if user is not None else self._name

    @property
    def type(self) -> Optional[Type]:
        user = self._function.user_vars.get(self.identifier)
        return user[0] if user is not None else self._type

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, Variable) and other._function is self._function
                and other.identifier == self.identifier)

    def __hash__(self) -> int:
        return hash((id(self._function), self.identifier))

    def __repr__(self) -> str:
        return f"<var {self.name}>"


class ReferenceSource:
    def __init__(self, function: Optional["Function"], arch: Optional[Architecture], address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address


class StringReference:
    def __init__(self, bv: "BinaryView", string_type: StringType, start: int, length: int) -> None:
        self._view = bv
        self._type = string_type
        self._start = start
        self._length = length

    @property
    def raw(self) -> bytes:
        return self._view.read(self._start, self._length)

    @property
    def value(self) -> str:
        return self.raw.decode("utf-16-le" if self._type == StringType.Utf16String else "utf-8", errors="replace")

    @property
    def type(self) -> StringType:
        return self._type

    @property
    def start(self) -> int:
        return self._start

    @property
    def length(self) -> int:
        return self._length


class TypeLibrary:
    def __init__(self, name: str, types: Dict[str, Type]) -> None:
        self.name = name
        self._types = types

    def get_named_type(self, name) -> Optional[Type]:
        return self._types.get(str(name))


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class DataVariable:
    def __init__(self, view: "BinaryView", address: int, type: Type, auto_discovered: bool) -> None:
        self.view = view
        self.address = address
        self.type = type
        self.auto_discovered = auto_discovered


class Function:
    def __init__(self, view: "BinaryView", start: int, end: Optional[int] = None, *, name: Optional[str] = None,
                 instructions: Sequence[MediumLevelILInstruction] = (), is_thunk: bool = False,
                 mlil_error: Optional[Exception] = None) -> None:
        self._view = view
        self._start = start
        self._end = end if end is not None else start + 0x100
        self._name = name or f"sub_{start:x}"
        self._mlil = MediumLevelILFunction(instructions)
        self._mlil_error = mlil_error
        self._is_thunk = is_thunk
        self.comments: Dict[int, str] = {}
        self.user_vars: Dict[int, Tuple[Type, str]] = {}
        self._vars: List[Variable] = []
        self._params: List[Variable] = []
        self.tags: List[Tuple[int, str, str]] = []  # (address, tag type, data)
        self.user_type: Optional[Type] = None

    # -- helpers for tests (not part of the real API)
    def add_var(self, name: str, var_type: Optional[Type] = None, *, user: bool = False,
                stack: Optional[int] = None) -> Variable:
        var = Variable(self, name, len(self._vars) + 1, var_type, stack)
        self._vars.append(var)
        if user:
            self.user_vars[var.identifier] = (var_type or Type("builtin", "void*"), name)
        return var

    def add_param(self, name: str, var_type: Optional[Type] = None) -> Variable:
        var = self.add_var(name, var_type)
        self._params.append(var)
        return var

    def set_instructions(self, instructions: Sequence[MediumLevelILInstruction],
                         blocks: Optional[Sequence[Tuple[int, int, Optional[int]]]] = None) -> None:
        self._mlil = MediumLevelILFunction(instructions, blocks)

    # -- real API
    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @property
    def arch(self) -> Optional[Architecture]:
        return self._view.arch

    @property
    def is_thunk(self) -> bool:
        return self._is_thunk

    @property
    def mlil(self) -> MediumLevelILFunction:
        if self._mlil_error is not None:
            raise self._mlil_error
        return self._mlil

    @property
    def vars(self) -> List[Variable]:
        return list(self._vars)

    @property
    def parameter_vars(self) -> List[Variable]:
        return list(self._params)

    @property
    def has_user_type(self) -> bool:
        return self.user_type is not None

    def set_user_type(self, value) -> None:
        if isinstance(value, str):
            value = self._view.parse_type_string(value)[0]
        self.user_type = value.immutable_copy()
        self._view.mutations.append(("function_type", self._start))

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Optional[Architecture] = None) -> None:
        if self._view.get_tag_type(tag_type) is None:
            return
        self.tags.append((addr if addr is not None else self._start, tag_type, data))
        self._view.mutations.append(("tag", addr))

    def get_tags_at(self, addr: int, arch: Optional[Architecture] = None, auto: Optional[bool] = None) -> List[Tag]:
        if auto:
            return []  # the fake only keeps user tags
        return [Tag(self._view.get_tag_type(t[1]) or TagType(t[1], ""), t[2]) for t in self.tags if t[0] == addr]

    def remove_user_address_tags_of_type(self, addr: int, tag_type: str, arch=None) -> None:
        self.tags = [t for t in self.tags if not (t[0] == addr and t[1] == tag_type)]

    def delete_user_var(self, var: Variable) -> None:
        self.user_vars.pop(var.identifier, None)
        self._view.mutations.append(("delete_var", self._start, var.identifier))

    def contains(self, addr: int) -> bool:
        return self._start <= addr < self._end

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._view.mutations.append(("function_comment", addr))
        self.comments[addr] = comment

    def create_user_var(self, var: Variable, var_type, name: str, ignore_disjoint_uses: bool = False) -> None:
        if isinstance(var_type, str):
            var_type = self._view.parse_type_string(var_type)[0]
        if not isinstance(var, Variable) or var._function is not self:
            raise TypeError("var must be a Variable of this function")
        self.user_vars[var.identifier] = (var_type.immutable_copy(), name)
        self._view.mutations.append(("user_var", self._start, var.identifier))

    def is_var_user_defined(self, var: Variable) -> bool:
        return var.identifier in self.user_vars


class BinaryView:
    """Bytearray-backed view with the subset of BinaryView that the plugin uses."""

    def __init__(self, data: bytes = b"", *, start: int = 0x140000000, arch: Optional[str] = "x86_64",
                 address_size: Optional[int] = None, segments: Optional[Sequence[Segment]] = None,
                 sections: Sequence[Section] = (), platform: Optional[Platform] = None, windows: bool = True,
                 filename: str = "sample.exe", library_types: Sequence[str] = ()) -> None:
        self._data = bytearray(data)
        self._start = start
        size = address_size or (4 if arch in ("x86", "armv7", "thumb2") else 8)
        self.arch = Architecture(arch, size) if arch else None
        if platform is None and windows:
            platform = Platform.windows(self.arch)
        self.platform = platform
        self.file = FileMetadata(filename)
        self.segments = list(segments) if segments is not None else [
            Segment(start, start + len(data), SegmentFlag.SegmentReadable | SegmentFlag.SegmentContainsData)]
        self.sections = list(sections)
        self.functions: List[Function] = []
        self.comments: Dict[int, str] = {}
        self.user_symbols: Dict[int, Symbol] = {}
        self.auto_symbols: List[Symbol] = []
        self.data_vars: Dict[int, DataVariable] = {}
        self.user_types: Dict[str, Type] = {}
        self.library_types = {name: Type("named", name, name=name) for name in library_types}
        self.imported_types: List[str] = []
        self.code_refs: Dict[int, List[ReferenceSource]] = {}
        self.data_refs: Dict[int, List[int]] = {}
        self.metadata: Dict[str, Any] = {}
        self.undo_groups = 0
        self.open_undo: Optional[str] = None
        self.mutations: List[tuple] = []
        self.analysis_updates = 0
        self.parse_calls: List[str] = []
        self.reads: List[tuple] = []
        self.strings: List[Tuple[int, int, StringType]] = []
        self.tag_types: Dict[str, TagType] = {}
        self.data_tags: List[Tuple[int, str, str]] = []
        self.reverted = 0

    # -- helpers for tests (not part of the real API)
    def add_function(self, start: int, end: Optional[int] = None, **kwargs: Any) -> Function:
        function = Function(self, start, end, **kwargs)
        self.functions.append(function)
        return function

    def add_code_ref(self, target: int, function: Optional[Function], address: int) -> None:
        self.code_refs.setdefault(target, []).append(ReferenceSource(function, self.arch, address))

    def add_data_ref(self, target: int, source: int) -> None:
        self.data_refs.setdefault(target, []).append(source)

    def add_auto_symbol(self, sym_type: SymbolType, addr: int, name: str, raw_name: Optional[str] = None) -> Symbol:
        symbol = auto_symbol(sym_type, addr, name, raw_name)
        self.auto_symbols.append(symbol)
        return symbol

    def write_bytes(self, addr: int, data: bytes) -> None:
        offset = addr - self._start
        self._data[offset:offset + len(data)] = data

    def add_string(self, addr: int, text: str, *, wide: bool = False) -> None:
        raw = text.encode("utf-16-le" if wide else "utf-8")
        self.write_bytes(addr, raw + (b"\x00\x00" if wide else b"\x00"))
        self.strings.append((addr, len(raw), StringType.Utf16String if wide else StringType.AsciiString))

    def _snapshot(self) -> Dict[str, Any]:
        state = {name: copy.copy(getattr(self, name)) for name in ("comments", "user_symbols", "data_vars",
                                                                   "user_types", "metadata", "tag_types",
                                                                   "data_tags", "mutations")}
        state["functions"] = [(f, dict(f.comments), dict(f.user_vars), list(f.tags), f.user_type)
                              for f in self.functions]
        return state

    def _restore(self, state: Dict[str, Any]) -> None:
        for name, value in state.items():
            if name != "functions":
                setattr(self, name, value)
        for function, comments, user_vars, tags, user_type in state["functions"]:
            function.comments, function.user_vars, function.tags, function.user_type = (comments, user_vars, tags,
                                                                                        user_type)
        self.reverted += 1

    def _known_type(self, name: str) -> bool:
        return (name in self.user_types or name in self.library_types
                or (self.platform is not None and self.platform.get_type_by_name(name) is not None))

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def read(self, addr: int, length: int) -> bytes:
        self.reads.append((addr, length))
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo and addr >= self._start else b""

    def is_valid_offset(self, addr: int) -> bool:
        return self._start <= addr < self.end

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        return next((s for s in self.segments if s.start <= addr < s.end), None)

    def get_strings(self, start: Optional[int] = None, length: Optional[int] = None) -> List[StringReference]:
        return [StringReference(self, kind, addr, size) for addr, size, kind in self.strings
                if (start is None or addr >= start) and (length is None or addr < start + length)]

    @property
    def address_comments(self) -> Dict[int, str]:
        return dict(self.comments)

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        self.comments[addr] = comment

    # -- symbols
    def _all_symbols(self) -> List[Symbol]:
        """User symbols replace the auto symbols at their address, as in Binary Ninja's symbol list."""
        return list(self.user_symbols.values()) + [s for s in self.auto_symbols if s.address not in self.user_symbols]

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        return next((s for s in self._all_symbols() if s.address == addr), None)

    def get_symbols_by_name(self, name: str, namespace: Any = None,
                            ordered_filter: Optional[List[SymbolType]] = None) -> List[Symbol]:
        return [s for s in self._all_symbols() if s.name == name]

    def get_symbols_of_type(self, sym_type: SymbolType, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> List[Symbol]:
        return [s for s in self._all_symbols() if s.type == sym_type]

    def define_user_symbol(self, sym: Symbol) -> None:
        if not isinstance(sym, Symbol):
            raise TypeError("define_user_symbol needs a Symbol")
        self.user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def undefine_user_symbol(self, sym: Symbol) -> None:
        if self.user_symbols.get(sym.address) is sym:
            del self.user_symbols[sym.address]
            self.mutations.append(("undefine_symbol", sym.address))

    # -- tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        self.tag_types[name] = TagType(name, icon)
        return self.tag_types[name]

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self.tag_types.get(name)

    def remove_tag_type(self, tag_type: str):
        self.tag_types.pop(tag_type, None)
        self.data_tags = [t for t in self.data_tags if t[1] != tag_type]
        for function in self.functions:
            function.tags = [t for t in function.tags if t[1] != tag_type]

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True):
        if tag_type_name in self.tag_types:
            self.data_tags.append((addr, tag_type_name, data))

    # -- references / functions
    def get_code_refs(self, addr: int, length: Optional[int] = None,
                      max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        yield from list(self.code_refs.get(addr, []))

    def get_data_refs(self, addr: int, length: Optional[int] = None,
                      max_items: Optional[int] = None) -> Iterator[int]:
        yield from list(self.data_refs.get(addr, []))

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        return next((f for f in self.functions if f.start == addr), None)

    def get_functions_containing(self, addr: int, plat: Optional[Platform] = None) -> List[Function]:
        return [f for f in self.functions if f.contains(addr)]

    # -- data variables
    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    def define_user_data_var(self, addr: int, var_type, name=None) -> Optional[DataVariable]:
        if isinstance(var_type, str):
            var_type = self.parse_type_string(var_type)[0]
        if not isinstance(var_type, Type):
            raise TypeError("var_type must be a Type")
        self.data_vars[addr] = DataVariable(self, addr, var_type.immutable_copy(), False)
        self.mutations.append(("data_var", addr))
        if name is not None:
            self.define_user_symbol(name if isinstance(name, Symbol) else Symbol(SymbolType.DataSymbol, addr, name))
        return self.data_vars[addr]

    def undefine_user_data_var(self, addr: int) -> None:
        if addr in self.data_vars and not self.data_vars[addr].auto_discovered:
            del self.data_vars[addr]
            self.mutations.append(("undefine_data_var", addr))

    # -- types
    def get_type_by_name(self, name) -> Optional[Type]:
        return self.user_types.get(str(name))

    @property
    def type_libraries(self) -> List[TypeLibrary]:
        return [TypeLibrary("fake.bntl", self.library_types)] if self.library_types else []

    def import_library_type(self, name: str, lib: Any = None) -> Optional[Type]:
        found = self.library_types.get(str(name))
        if found is not None and str(name) not in self.imported_types:
            self.imported_types.append(str(name))
        return found

    def parse_types_from_string(self, text: str, options: Optional[List[str]] = None,
                                include_dirs: Optional[List[str]] = None,
                                import_dependencies: bool = True) -> BasicTypeParserResult:
        if not isinstance(text, str):
            raise ValueError("Source must be a string")
        self.parse_calls.append(text)
        types = _Parser(text, self._known_type).parse()
        return BasicTypeParserResult(types, {}, {})

    def parse_type_string(self, text: str, import_dependencies: bool = True) -> Tuple[Type, QualifiedName]:
        parser = _Parser(text, self._known_type)
        parsed = parser.base_type()
        name = parser.identifier() if parser.peek() not in (None, "(") else ""
        if parser.peek() == "(":  # a function type: RET NAME(PARAMS)
            params = parser.parameters()
            parsed = Type("function", f"{parsed.text} ({', '.join(p.text for p in params)})", target=parsed,
                          params=params)
        if parser.peek() is not None:
            raise SyntaxError(f"unexpected {parser.peek()!r} in type string")
        return parsed, QualifiedName(name)

    def define_user_type(self, name, type_obj) -> None:
        if isinstance(type_obj, str):
            type_obj, parsed_name = self.parse_type_string(type_obj)
            name = name if name is not None else parsed_name
        if name is None or not str(name):
            raise ValueError("name can only be None if named type is derived from string passed to type_obj")
        self.user_types[str(name)] = type_obj.immutable_copy()
        self.mutations.append(("type", str(name)))

    # -- metadata
    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        self.metadata[key] = json.loads(json.dumps(md))  # metadata only holds JSON-like values

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return json.loads(json.dumps(self.metadata[key]))

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    # -- undo / analysis
    @contextmanager
    def undoable_transaction(self):
        """Like Binary Ninja: changes made inside are reverted when an exception leaves the block."""
        self.undo_groups += 1
        self.open_undo = "transaction"
        state = self._snapshot()
        try:
            yield
        except BaseException:
            self._restore(state)
            raise
        finally:
            self.open_undo = None

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.open_undo = f"undo-{self.undo_groups}"
        self._undo_state = self._snapshot()
        return self.open_undo

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        self.open_undo = None

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        self._restore(self._undo_state)
        self.open_undo = None

    def update_analysis(self) -> None:
        self.analysis_updates += 1

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        REPORTS.append((self, title, contents, contents))


FakeBinaryView = BinaryView
