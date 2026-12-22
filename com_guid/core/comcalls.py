"""COM calls: which argument is a CLSID, an IID, a LIBID, a service ID or an interface out-pointer.

The Binary Ninja adapter turns every call it finds into a :class:`CallSite`
(an API name plus abstract :class:`Arg` values); :func:`resolve_call` reads
the GUIDs the arguments point to and names them with a
:class:`~.database.GUIDDatabase`.

:data:`API_SPECS` holds the argument roles of about 1,100 exported functions:
generated from win32metadata (``data/apis.json.gz``: every function with a
GUID parameter (CLSID, IID, LIBID, service ID, FOLDERID_ ...), an interface
out-parameter or an interface pointer as its return value) and overridden
by the hand-written :data:`HANDWRITTEN_SPECS`, which also model what the
metadata cannot say (the CLSID inside ``CoGetObject``'s moniker string, the
GUID that ``CLSIDFromString`` and ``CLSIDFromProgID`` produce).

Interface methods are modelled too: :func:`method_spec` derives the roles of
a vtable method (``IWbemLocator::ConnectServer`` hands out an
``IWbemServices*``), and ``IUnknown::QueryInterface``, vtable slot 0 of every
COM interface, is :data:`QUERY_INTERFACE`.  :func:`derive_wrapper_spec`
describes a function that forwards its own parameters to such a call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Collection, Container, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from .database import (KIND_CLSID, KIND_GUID, KIND_IID, KIND_LIBID, GUIDDatabase, GUIDInfo,
                       is_valid_name, is_valid_progid, read_bundled_file)
from .errors import ParseError
from .guid import GUID, plausible_guid_bytes
from .jsonio import decode_json
from .textguid import guids_in_text
from .vtable import KNOWN_VTABLES, InterfaceCatalog, InterfaceVTable, VTableMethod

__all__ = [
    "API_SPECS",
    "APIS_FILE",
    "ARG_ADDRESS_OF",
    "ARG_CONST",
    "ARG_FIELD",
    "ARG_OTHER",
    "ARG_PARAM",
    "ARG_RESULT",
    "ApiCatalog",
    "ApiSpec",
    "Arg",
    "CallOutput",
    "CallSite",
    "ComCall",
    "GuidArg",
    "HANDWRITTEN_SPECS",
    "KIND_CALL",
    "KIND_COMPARE",
    "KIND_METHOD",
    "MAX_ARGS",
    "MAX_MULTI_QI",
    "OLEAUT32_ORDINALS",
    "QUERY_INTERFACE",
    "RETURN_INDEX",
    "ROLES",
    "ROLE_PROGID",
    "ROLE_SID",
    "TYPE_SOURCE_FALLBACK",
    "TYPE_SOURCE_KNOWN",
    "TYPE_SOURCE_NONE",
    "TYPE_SOURCE_VIEW",
    "choose_interface_type",
    "choose_variable_interface",
    "derive_wrapper_spec",
    "lookup_role",
    "method_spec",
    "normalize_api_name",
    "resolve_call",
    "role_of_parameter",
    "unique_calls",
]

QUERY_INTERFACE = "IUnknown::QueryInterface"
RETURN_INDEX = -1  # the "position" of a return value among the out-pointers of a call
MAX_ARGS = 64
MAX_API_NAME = 512
MAX_MULTI_QI = 16
APIS_FILE = "apis.json.gz"
APIS_FORMAT = "com-guid-apis"
APIS_VERSION = 1
MAX_APIS_BYTES = 8 * 1024 * 1024

ROLE_SID = "SID"  # a service ID (IServiceProvider::QueryService, IUnknown_QueryService, MFGetService)
ROLE_PROGID = "PROGID"  # a ProgID string whose CLSID is meant (CLSIDFromProgID)
ROLES = (KIND_CLSID, KIND_IID, KIND_LIBID, ROLE_SID, KIND_GUID)
_TEXT_ROLES = (KIND_CLSID, KIND_IID, ROLE_PROGID)

KIND_CALL = "call"
KIND_METHOD = "method"
KIND_COMPARE = "compare"

ARG_CONST = "const"
ARG_ADDRESS_OF = "address_of"
ARG_FIELD = "field"
ARG_PARAM = "param"
ARG_RESULT = "result"
ARG_OTHER = "other"
_ARG_KINDS = frozenset({ARG_CONST, ARG_ADDRESS_OF, ARG_FIELD, ARG_PARAM, ARG_RESULT, ARG_OTHER})

#: Export ordinals of oleaut32.dll for the APIs of :data:`API_SPECS` it exports (identical in the x86 and x64
#: DLLs; the import library of MSVC imports several of them by ordinal).
OLEAUT32_ORDINALS: Mapping[int, str] = MappingProxyType({
    31: "CreateDispTypeInfo", 32: "CreateStdDispatch", 33: "RegisterActiveObject", 35: "GetActiveObject",
    45: "SafeArrayGetRecordInfo", 160: "CreateTypeLib", 161: "LoadTypeLib", 162: "LoadRegTypeLib",
    164: "QueryPathOfRegTypeLib", 180: "CreateTypeLib2", 183: "LoadTypeLibEx", 186: "UnRegisterTypeLib",
    200: "GetErrorInfo", 202: "CreateErrorInfo", 322: "GetRecordInfoFromGuids", 323: "GetRecordInfoFromTypeInfo",
    401: "OleLoadPictureEx", 402: "OleLoadPictureFileEx", 417: "OleCreatePropertyFrame", 418: "OleLoadPicture",
    419: "OleCreatePictureIndirect", 420: "OleCreateFontIndirect", 422: "OleLoadPictureFile",
    424: "OleLoadPicturePath", 443: "UnRegisterTypeLibForUser",
})


def _check_index(value: Optional[int], what: str) -> None:
    if value is not None and (not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < MAX_ARGS):
        raise ValueError(f"{what} must be an argument position from 0 to {MAX_ARGS - 1}, not {value!r}")


@dataclass(frozen=True)
class ApiSpec:
    """Argument positions (0-based) of one API or method and what they mean.

    ``clsid``/``iid``/``libid``/``service`` are GUID arguments (``iid`` is the
    one that names the interface of ``out``); ``extra_guids`` are further
    ``(role, position)`` pairs.  ``out`` receives the interface pointer
    (``out_interface`` fixes the interface when there is no IID);
    ``extra_outs`` are further ``(position, interface)`` out-pointers.
    ``multi_qi`` is ``(count position, MULTI_QI array position)``.  ``text``
    is a string argument holding a GUID (or a ProgID, ``text_role``
    ``PROGID``); ``guid_out`` is ``(position, role)`` of a GUID the call
    writes (``CLSIDFromString``).  ``wraps`` names the call that a derived
    wrapper spec forwards to; ``kind`` is ``call``, ``method`` or ``compare``;
    ``names`` optionally names the arguments by position (methods have them).
    ``returns`` is the interface of an interface pointer the call returns as its
    value (``SHCreateMemStream`` returns an ``IStream*``).
    """

    name: str
    clsid: Optional[int] = None
    iid: Optional[int] = None
    libid: Optional[int] = None
    out: Optional[int] = None
    out_interface: Optional[str] = None
    service: Optional[int] = None
    extra_guids: Tuple[Tuple[str, int], ...] = ()
    extra_outs: Tuple[Tuple[int, str], ...] = ()
    multi_qi: Optional[Tuple[int, int]] = None
    text: Optional[int] = None
    text_role: Optional[str] = None
    guid_out: Optional[Tuple[int, str]] = None
    module: str = ""
    wraps: Optional[str] = None
    kind: str = KIND_CALL
    names: Tuple[str, ...] = ()
    returns: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or len(self.name) > MAX_API_NAME:
            raise ValueError(f"bad API name {self.name!r}")
        for what in ("clsid", "iid", "libid", "out", "service", "text"):
            _check_index(getattr(self, what), what)
        object.__setattr__(self, "extra_guids", tuple(tuple(g) for g in self.extra_guids))
        object.__setattr__(self, "extra_outs", tuple(tuple(o) for o in self.extra_outs))
        for role, index in self.extra_guids:
            if role not in ROLES:
                raise ValueError(f"unknown GUID role {role!r}")
            _check_index(index, "extra GUID")
        for index, interface in self.extra_outs:
            _check_index(index, "extra out-pointer")
            if not is_valid_name(interface):
                raise ValueError(f"bad interface name {interface!r}")
        for interface in (self.out_interface, self.returns):
            if interface is not None and not is_valid_name(interface):
                raise ValueError(f"bad interface name {interface!r}")
        if self.multi_qi is not None:
            object.__setattr__(self, "multi_qi", tuple(self.multi_qi))
            if len(self.multi_qi) != 2:
                raise ValueError("multi_qi must be (count position, array position)")
            for index in self.multi_qi:
                _check_index(index, "multi_qi")
        if (self.text is None) != (self.text_role is None) or (self.text_role not in (None,) + _TEXT_ROLES):
            raise ValueError(f"text and text_role go together; text_role is one of {', '.join(_TEXT_ROLES)}")
        if self.guid_out is not None:
            object.__setattr__(self, "guid_out", tuple(self.guid_out))
            if len(self.guid_out) != 2 or self.guid_out[1] not in (KIND_CLSID, KIND_IID):
                raise ValueError("guid_out must be (position, CLSID or IID)")
            _check_index(self.guid_out[0], "guid_out")
        if self.kind not in (KIND_CALL, KIND_METHOD, KIND_COMPARE):
            raise ValueError(f"unknown spec kind {self.kind!r}")
        object.__setattr__(self, "names", tuple(self.names))
        if len(self.names) > MAX_ARGS or not all(is_valid_name(n) for n in self.names):
            raise ValueError("names must be C identifiers, one per argument")

    def argument_name(self, index: int) -> str:
        """The name of argument ``index`` (``arg <index>`` when the spec has no names; ``return value`` for
        :data:`RETURN_INDEX`)."""
        if index == RETURN_INDEX:
            return "return value"
        return self.names[index] if 0 <= index < len(self.names) else f"arg {index}"

    @property
    def primary_output(self) -> Optional[int]:
        """The position of the out-pointer that names the call's interface: ``out``, else
        :data:`RETURN_INDEX` when the call returns an interface pointer, else ``None``."""
        if self.out is not None:
            return self.out
        return RETURN_INDEX if self.returns is not None else None

    @property
    def plain_guids_only(self) -> bool:
        """True when the spec only reads plain GUIDs (``SHGetKnownFolderPath``'s ``FOLDERID_*``): no CLSID,
        IID, LIBID or service ID, no out-pointer, no return value, no MULTI_QI array and no GUID text."""
        roles = {role for role, _index in self.guid_args()}
        return (bool(roles) and roles <= {KIND_GUID} and not self.outputs() and self.returns is None
                and self.multi_qi is None and self.text is None and self.guid_out is None)

    def guid_args(self) -> Tuple[Tuple[str, int], ...]:
        """``(role, position)`` of every GUID argument, in position order."""
        roles = [(KIND_CLSID, self.clsid), (KIND_IID, self.iid), (KIND_LIBID, self.libid), (ROLE_SID, self.service)]
        found = [(role, index) for role, index in roles if index is not None] + list(self.extra_guids)
        seen = set()
        unique = []
        for role, index in sorted(found, key=lambda r: (r[1], ROLES.index(r[0]))):
            if index not in seen:
                seen.add(index)
                unique.append((role, index))
        return tuple(unique)

    def outputs(self) -> Tuple[Tuple[int, Optional[str]], ...]:
        """``(position, fixed interface or None)`` of every interface out-pointer, ``out`` first."""
        primary = ((self.out, self.out_interface),) if self.out is not None else ()
        return primary + tuple((index, interface) for index, interface in self.extra_outs if index != self.out)


def _spec(name: str, **roles) -> ApiSpec:
    return ApiSpec(name, **roles)


#: Hand-written argument roles (positions checked against win32metadata in the tests).  They win over the
#: generated table.
HANDWRITTEN_SPECS: Mapping[str, ApiSpec] = MappingProxyType({spec.name: spec for spec in (
    _spec("CoCreateInstance", clsid=0, iid=3, out=4, module="ole32.dll"),
    _spec("CoCreateInstanceEx", clsid=0, multi_qi=(4, 5), module="ole32.dll"),
    _spec("CoCreateInstanceFromApp", clsid=0, multi_qi=(4, 5), module="ole32.dll"),
    _spec("CoGetClassObject", clsid=0, iid=3, out=4, module="ole32.dll"),
    _spec("CoGetInstanceFromFile", clsid=1, multi_qi=(6, 7), module="ole32.dll"),
    _spec("CoRegisterClassObject", clsid=0, module="ole32.dll"),
    _spec("CoGetObject", iid=2, out=3, text=0, text_role=KIND_CLSID, module="ole32.dll"),
    _spec("CoGetObjectContext", iid=0, out=1, module="ole32.dll"),
    _spec("CoGetCallContext", iid=0, out=1, module="ole32.dll"),
    _spec("CoGetInterfaceAndReleaseStream", iid=1, out=2, module="ole32.dll"),
    _spec("CoUnmarshalInterface", iid=1, out=2, module="ole32.dll"),
    _spec("CoMarshalInterface", iid=1, module="ole32.dll"),
    _spec("CoMarshalInterThreadInterfaceInStream", iid=0, out=2, out_interface="IStream", module="ole32.dll"),
    _spec("CoGetPSClsid", iid=0, module="ole32.dll"),
    _spec("DllGetClassObject", clsid=0, iid=1, out=2),
    _spec("GetActiveObject", clsid=0, out=2, out_interface="IUnknown", module="oleaut32.dll"),
    _spec("RegisterActiveObject", clsid=1, module="oleaut32.dll"),
    _spec("OleCreate", clsid=0, iid=1, out=6, module="ole32.dll"),
    _spec("SHCoCreateInstance", clsid=1, iid=3, out=4, module="shell32.dll"),
    _spec("IUnknown_QueryService", service=1, iid=2, out=3, module="shlwapi.dll"),
    _spec("MFGetService", service=1, iid=2, out=3, module="mf.dll"),
    _spec("LoadRegTypeLib", libid=0, out=4, out_interface="ITypeLib", module="oleaut32.dll"),
    _spec("QueryPathOfRegTypeLib", libid=0, module="oleaut32.dll"),
    _spec("CLSIDFromString", text=0, text_role=KIND_CLSID, guid_out=(1, KIND_CLSID), module="ole32.dll"),
    _spec("IIDFromString", text=0, text_role=KIND_IID, guid_out=(1, KIND_IID), module="ole32.dll"),
    _spec("CLSIDFromProgID", text=0, text_role=ROLE_PROGID, guid_out=(1, KIND_CLSID), module="ole32.dll"),
    _spec("CLSIDFromProgIDEx", text=0, text_role=ROLE_PROGID, guid_out=(1, KIND_CLSID), module="ole32.dll"),
    _spec("StringFromIID", iid=0, module="ole32.dll"),
    _spec("StringFromGUID2", extra_guids=((KIND_GUID, 0),), module="ole32.dll"),
    _spec(QUERY_INTERFACE, iid=1, out=2, kind=KIND_METHOD),
)})


class ApiCatalog(Mapping[str, ApiSpec]):
    """Read-only mapping API name -> :class:`ApiSpec`: the generated table (loaded on first use through
    ``loader``) with :data:`HANDWRITTEN_SPECS` on top.  A broken data file leaves the hand-written specs."""

    def __init__(self, loader: Optional[Callable[[], object]] = None, *,
                 overrides: Mapping[str, ApiSpec] = HANDWRITTEN_SPECS) -> None:
        self._loader = loader
        self._overrides = dict(overrides)
        self._specs: Optional[Dict[str, ApiSpec]] = None
        self._error: Optional[str] = None
        self.source = ""

    @property
    def error(self) -> Optional[str]:
        """Why the generated data could not be loaded (``None`` when it loaded or there is none)."""
        self._load()
        return self._error

    @classmethod
    def from_document(cls, document: object, **kwargs) -> "ApiCatalog":
        return cls(lambda: document, **kwargs)

    def _load(self) -> Dict[str, ApiSpec]:
        if self._specs is None:
            specs: Dict[str, ApiSpec] = {}
            if self._loader is not None:
                try:
                    specs, self.source = _parse_apis(self._loader())
                except (OSError, ParseError) as exc:
                    self._error = str(exc)
                    specs = {}
            specs.update(self._overrides)
            self._specs = specs
        return self._specs

    def __getitem__(self, name: str) -> ApiSpec:
        return self._load()[name]

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._load()

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(self._load()))

    def __len__(self) -> int:
        return len(self._load())


def _parse_apis(document: object) -> Tuple[Dict[str, ApiSpec], str]:
    if not isinstance(document, dict) or document.get("format") != APIS_FORMAT:
        raise ParseError(f"not an API database (format must be {APIS_FORMAT!r})")
    if type(document.get("version")) is not int or document.get("version") != APIS_VERSION:
        raise ParseError(f"unsupported API database version {document.get('version')!r}")
    entries = document.get("apis")
    source = document.get("source", "")
    if not isinstance(entries, list) or not isinstance(source, str):
        raise ParseError("apis must be a list and source a string")
    specs: Dict[str, ApiSpec] = {}
    for number, entry in enumerate(entries):
        try:
            name, module, roles = entry
            if not is_valid_name(name) or not isinstance(module, str) or not isinstance(roles, dict):
                raise ValueError("bad entry")
            specs[name] = _spec_from_roles(name, module, roles)
        except (TypeError, ValueError) as exc:
            raise ParseError(f"API entry {number}: {exc}") from None
    return specs, source


def _spec_from_roles(name: str, module: str, roles: dict) -> ApiSpec:
    unknown = set(roles) - {"guids", "out", "out_interface", "iid", "extra_outs", "multi_qi", "returns"}
    if unknown:
        raise ValueError(f"unknown keys {sorted(unknown)}")
    found: Dict[str, Optional[int]] = {"clsid": None, "iid": roles.get("iid"), "libid": None, "service": None}
    extra = []
    for role, index in roles.get("guids", []):
        key = {KIND_CLSID: "clsid", KIND_IID: "iid", KIND_LIBID: "libid", ROLE_SID: "service"}.get(role)
        if key is not None and found[key] == index:
            continue  # the IID that "iid" already names
        if key is not None and found[key] is None:
            found[key] = index
        else:
            extra.append((role, index))
    multi_qi = roles.get("multi_qi")
    return ApiSpec(name, found["clsid"], found["iid"], found["libid"], roles.get("out"), roles.get("out_interface"),
                   found["service"], tuple(extra), tuple(tuple(o) for o in roles.get("extra_outs", [])),
                   tuple(multi_qi) if multi_qi is not None else None, module=module.lower(),
                   returns=roles.get("returns"))


def _bundled_apis() -> object:
    return decode_json(read_bundled_file(APIS_FILE, MAX_APIS_BYTES), max_bytes=MAX_APIS_BYTES,
                       what="API database")


#: Normalised API name -> argument roles (read-only; the generated part is loaded on first use).
API_SPECS = ApiCatalog(_bundled_apis)

_DECORATION = re.compile(r"@\d{1,4}$")
_ORDINAL_FORMS = (
    re.compile(r"(?i)ordinal_(?P<module>[a-z0-9_.-]+?)(?:[._]dll)?_(?P<number>\d{1,5})"),
    re.compile(r"(?i)(?:ordinal_|#)(?P<number>\d{1,5})"),
)


def _ordinal_name(name: str, module: Optional[str]) -> Optional[str]:
    for pattern in _ORDINAL_FORMS:
        match = pattern.fullmatch(name)
        if match is None:
            continue
        found = match.groupdict().get("module") or module or ""
        if found.lower().rsplit(".dll", 1)[0] != "oleaut32":
            return None
        return OLEAUT32_ORDINALS.get(int(match.group("number")))
    return None


def normalize_api_name(raw: object, module: object = None, *, specs: Container[str] = API_SPECS) -> Optional[str]:
    """Map an import or thunk symbol name to a key of :data:`API_SPECS` (``None`` if it is not one).

    Handles module qualifiers (``ole32.dll!CoCreateInstance``), import-table
    prefixes (``__imp_``, ``_imp_``), thunk prefixes (``j_``), x86
    decorations (``_CoCreateInstance@20``) and oleaut32 imports by ordinal
    (``Ordinal_OLEAUT32_162``, ``oleaut32.dll!Ordinal_162`` or ``#162`` with
    ``module`` ``oleaut32``).
    """
    if not isinstance(raw, str) or not raw or len(raw) > MAX_API_NAME:
        return None
    name = raw.strip()
    hint = module.strip() if isinstance(module, str) else None
    if "!" in name:
        hint, name = name.rsplit("!", 1)
    for prefix in ("__imp_", "_imp_", "j_"):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    name = _DECORATION.sub("", name)
    ordinal = _ordinal_name(name, hint)
    if ordinal is not None:
        name = ordinal
    if name not in specs and name.startswith("_") and name[1:] in specs:
        name = name[1:]
    return name if name in specs and name != QUERY_INTERFACE else None


@dataclass(frozen=True)
class Arg:
    """An argument as the adapter could determine it.

    ``const``: a constant (``value``, usually the address of a GUID);
    ``address_of``: the address of the local variable ``var`` plus ``value``
    bytes (``&var``); ``field``: the variable ``var`` (a pointer) plus
    ``value`` bytes (``&this->field``); ``param``: the function's own
    parameter number ``value``; ``result``: the variable ``var`` that
    receives the call's return value; ``other``: anything else.  ``var`` is an
    opaque, hashable handle chosen by the adapter.  For an ``address_of``
    GUID argument the adapter may add what the variable holds: ``guid``
    (built on the stack or copied there), ``progid`` (filled by
    ``CLSIDFromProgID``) and ``text`` (the string that produced it).
    """

    kind: str
    value: int = 0
    var: object = None
    guid: Optional[GUID] = None
    progid: Optional[str] = None
    text: Optional[str] = None

    def __post_init__(self) -> None:
        if self.kind not in _ARG_KINDS:
            raise ValueError(f"unknown argument kind {self.kind!r}")
        if not isinstance(self.value, int) or isinstance(self.value, bool):
            raise TypeError("value must be an int")
        if self.guid is not None and not isinstance(self.guid, GUID):
            raise TypeError("guid must be a GUID")

    @classmethod
    def const(cls, value: int) -> "Arg":
        return cls(ARG_CONST, value)

    @classmethod
    def address_of(cls, var: object, offset: int = 0, *, guid: Optional[GUID] = None, progid: Optional[str] = None,
                   text: Optional[str] = None) -> "Arg":
        return cls(ARG_ADDRESS_OF, offset, var, guid, progid, text)

    @classmethod
    def field(cls, var: object, offset: int) -> "Arg":
        return cls(ARG_FIELD, offset, var)

    @classmethod
    def param(cls, index: int, var: object = None) -> "Arg":
        return cls(ARG_PARAM, index, var)

    @classmethod
    def result(cls, var: object) -> "Arg":
        return cls(ARG_RESULT, 0, var)

    @classmethod
    def other(cls) -> "Arg":
        return cls(ARG_OTHER)


@dataclass(frozen=True)
class CallSite:
    """A call of ``api`` (a key of :data:`API_SPECS` or a method/wrapper name) at ``address``.

    ``multi_qi`` holds the ``pIID`` member of each ``MULTI_QI`` element as the
    adapter could read it; ``result`` is the variable that receives the
    return value (an :data:`ARG_RESULT` argument), when there is one.
    """

    address: int
    api: str
    args: Tuple[Arg, ...]
    function: Optional[str] = None
    multi_qi: Tuple[Arg, ...] = ()
    result: Optional[Arg] = None

    def __post_init__(self) -> None:
        args = tuple(self.args)
        if len(args) > MAX_ARGS:
            raise ValueError(f"more than {MAX_ARGS} arguments")
        if not all(isinstance(arg, Arg) for arg in args):
            raise TypeError("args must be Arg instances")
        object.__setattr__(self, "args", args)
        elements = tuple(self.multi_qi)
        if len(elements) > MAX_MULTI_QI or not all(isinstance(arg, Arg) for arg in elements):
            raise ValueError(f"multi_qi must be at most {MAX_MULTI_QI} Arg instances")
        object.__setattr__(self, "multi_qi", elements)
        if self.result is not None and (not isinstance(self.result, Arg) or self.result.kind != ARG_RESULT):
            raise TypeError("result must be an Arg of kind result")


@dataclass(frozen=True)
class GuidArg:
    """A GUID argument: where it points, the GUID there and its database name for the argument's role.

    ``address`` is set for a GUID in global memory, ``local`` for one in a
    stack variable; ``text`` is the string it was parsed from, ``progid`` the
    ProgID it stands for; ``element`` numbers ``MULTI_QI`` entries.
    """

    role: str
    index: int
    address: Optional[int] = None
    guid: Optional[GUID] = None
    info: Optional[GUIDInfo] = None
    text: Optional[str] = None
    progid: Optional[str] = None
    local: object = None
    element: Optional[int] = None

    @property
    def symbol(self) -> Optional[str]:
        """``IID_IWbemLocator`` for known GUIDs, ``IID_DC12A687_...`` for unknown ones, ``IID_NULL`` for the
        all-zero GUID, ``None`` if unread."""
        if self.info is not None:
            return self.info.symbol
        if self.is_null:
            return f"{self.role}_NULL"
        if self.guid is not None:
            return f"{self.role}_{self.guid.to_identifier()}"
        return None

    @property
    def is_null(self) -> bool:
        """True when the argument was read and is the all-zero GUID (``IID_NULL``, ``GUID_NULL``)."""
        return self.guid is not None and self.guid.is_null

    @property
    def resolved(self) -> bool:
        return self.guid is not None or self.progid is not None


@dataclass(frozen=True)
class CallOutput:
    """An interface out-pointer of a call: the argument, its position and the interface it receives."""

    arg: Arg
    index: int
    interface: Optional[str] = None
    primary: bool = True


@dataclass(frozen=True)
class ComCall:
    """A resolved call: its GUID arguments, where interface pointers go and which interfaces they are."""

    site: CallSite
    spec: ApiSpec
    guids: Tuple[GuidArg, ...]
    out: Optional[Arg] = None
    interface: Optional[str] = None
    outputs: Tuple[CallOutput, ...] = ()
    multi_qi: Tuple[GuidArg, ...] = ()
    produced: Optional[GuidArg] = None

    def guid(self, role: str) -> Optional[GuidArg]:
        return next((g for g in self.guids if g.role == role), None)

    @property
    def clsid(self) -> Optional[GuidArg]:
        return self.guid(KIND_CLSID)

    @property
    def iid(self) -> Optional[GuidArg]:
        """The IID argument that names the out-pointer's interface (else the first IID argument)."""
        if self.spec.iid is not None:
            found = next((g for g in self.guids if g.index == self.spec.iid), None)
            if found is not None:
                return found
        return self.guid(KIND_IID)

    @property
    def libid(self) -> Optional[GuidArg]:
        return self.guid(KIND_LIBID)

    @property
    def service(self) -> Optional[GuidArg]:
        return self.guid(ROLE_SID)

    def resolved_guids(self) -> Iterator[GuidArg]:
        """GUID arguments (MULTI_QI IIDs included) whose GUID could be read from global memory (``IID_NULL``
        is left out: sixteen zero bytes are not worth a symbol)."""
        return (g for g in self.guids + self.multi_qi if g.guid is not None and g.address is not None
                and not g.is_null)

    def local_guids(self) -> Iterator[GuidArg]:
        """GUID arguments that live in a stack variable."""
        return (g for g in self.guids + self.multi_qi if g.local is not None and g.resolved)


GuidReader = Callable[[int], Optional[GUID]]
TextReader = Callable[[int], Optional[str]]


def _read(read_guid: GuidReader, address: int) -> Optional[GUID]:
    """The GUID at ``address`` (the all-zero GUID too: it is ``IID_NULL``), ``None`` when unreadable."""
    try:
        guid = read_guid(address)
    except ParseError:
        return None
    return guid if isinstance(guid, GUID) else None


def lookup_role(database: GUIDDatabase, guid: GUID, role: str) -> Optional[GUIDInfo]:
    """The name of ``guid`` for an argument of ``role``.

    CLSID, IID and LIBID arguments need a name of that kind.  A service ID
    takes a ``SID_*`` name, else an IID name (most services are named after
    their interface), else any other GUID name.  A plain GUID argument takes
    a ``GUID``-kind name, else the primary name.
    """
    if role in (KIND_CLSID, KIND_IID, KIND_LIBID):
        return database.lookup_kind(guid, role)
    names = database.lookup_all(guid)
    if role == ROLE_SID:
        return (next((n for n in names if n.kind == KIND_GUID and n.name.startswith("SID_")), None)
                or next((n for n in names if n.kind == KIND_IID), None)
                or next((n for n in names if n.kind == KIND_GUID), None))
    return next((n for n in names if n.kind == KIND_GUID), None) or (names[0] if names else None)


def _guid_argument(role: str, index: int, arg: Optional[Arg], read_guid: GuidReader,
                   database: GUIDDatabase) -> GuidArg:
    if arg is None:
        return GuidArg(role, index)
    if arg.kind == ARG_CONST and arg.value > 0:  # 0 is a NULL pointer, not the address of a GUID
        guid = _read(read_guid, arg.value)
        info = lookup_role(database, guid, role) if guid is not None and not guid.is_null else None
        return GuidArg(role, index, arg.value, guid, info)
    if arg.kind == ARG_ADDRESS_OF and (arg.guid is not None or arg.progid is not None):
        guid = arg.guid
        if guid is None and arg.progid is not None:
            guid = database.clsid_for_progid(arg.progid)
        info = lookup_role(database, guid, role) if guid is not None and not guid.is_null else None
        # The string a local GUID was parsed from is only worth showing while the GUID itself is unknown.
        text = arg.text if guid is None or info is None else None
        return GuidArg(role, index, None, guid, info, text, arg.progid, arg.var)
    return GuidArg(role, index)


def _text_argument(spec: ApiSpec, args: Sequence[Arg], read_text: Optional[TextReader],
                   database: GUIDDatabase) -> Optional[GuidArg]:
    if spec.text is None or read_text is None or spec.text >= len(args):
        return None
    arg = args[spec.text]
    if arg.kind != ARG_CONST or arg.value <= 0:  # 0 is a NULL pointer, not the address of a string
        return None
    try:
        text = read_text(arg.value)
    except ParseError:
        text = None
    if not isinstance(text, str) or not text:
        return None
    if spec.text_role == ROLE_PROGID:
        progid = text.strip()
        if not is_valid_progid(progid):
            return GuidArg(KIND_CLSID, spec.text, text=text)
        clsid = database.clsid_for_progid(progid)
        info = database.lookup_kind(clsid, KIND_CLSID) if clsid is not None else None
        return GuidArg(KIND_CLSID, spec.text, None, clsid, info, text, progid)
    found = guids_in_text(text, limit=1)
    role = spec.text_role or KIND_CLSID
    if not found:
        return GuidArg(role, spec.text, text=text)
    guid = found[0][1]
    return GuidArg(role, spec.text, None, guid, lookup_role(database, guid, role), text)


def resolve_call(site: CallSite, read_guid: GuidReader, database: GUIDDatabase, *, spec: Optional[ApiSpec] = None,
                 read_text: Optional[TextReader] = None,
                 catalog: Optional[InterfaceCatalog] = None) -> Optional[ComCall]:
    """Resolve the GUID arguments of ``site``; ``None`` if its API is unknown.

    ``spec`` overrides the lookup of ``site.api`` in :data:`API_SPECS` (for
    methods and wrappers).  ``read_guid(address)`` returns the GUID stored at
    ``address`` (``None`` or :class:`ParseError` when it cannot be read) and
    ``read_text(address)`` the string there.  A GUID is named only with a
    database name for the argument's role.  The interface of an out-pointer
    is the API's fixed interface or the IID's interface; an interface pointer
    returned as the call's value goes to ``site.result`` (an output at
    :data:`RETURN_INDEX`).  ``QueryInterface`` calls are dropped unless their
    IID could be read and is known or at least looks like a real GUID; calls of
    functions that only read plain GUIDs (:attr:`ApiSpec.plain_guids_only`)
    are dropped unless one of those GUIDs could be read.
    """
    spec = spec or API_SPECS.get(site.api)
    if spec is None:
        return None
    catalog = catalog if catalog is not None else KNOWN_VTABLES
    args = site.args
    guids = [_guid_argument(role, index, args[index] if index < len(args) else None, read_guid, database)
             for role, index in spec.guid_args()]
    text = _text_argument(spec, args, read_text, database)
    produced = None
    if text is not None:
        if spec.guid_out is not None:
            out_index, out_role = spec.guid_out
            target = args[out_index] if out_index < len(args) else None
            produced = GuidArg(out_role, out_index, None, text.guid,
                               lookup_role(database, text.guid, out_role) if text.guid is not None else None,
                               text.text, text.progid, target.var if target is not None else None)
        guids = sorted(guids + [text], key=lambda g: g.index)
    probe = ComCall(site, spec, tuple(guids))
    iid = probe.iid
    if spec.name == QUERY_INTERFACE and (iid is None or iid.guid is None or iid.is_null or
                                         (iid.info is None and not plausible_guid_bytes(iid.guid.to_bytes()))):
        return None
    if spec.plain_guids_only and not any(g.resolved for g in guids):
        return None  # SHGetKnownFolderPath(<unreadable>): nothing worth a comment
    primary_interface = spec.out_interface
    if primary_interface is None and iid is not None and iid.guid is not None:
        primary_interface = catalog.name_for_iid(iid.guid) or (iid.info.name if iid.info is not None else None)
    outputs = []
    for position, fixed in spec.outputs():
        arg = args[position] if position < len(args) else None
        if arg is None or arg.kind in (ARG_OTHER, ARG_PARAM):
            continue
        interface = primary_interface if position == spec.out else fixed
        outputs.append(CallOutput(arg, position, interface, position == spec.out))
    if spec.returns is not None:
        if spec.out is None:
            primary_interface = spec.returns
        if site.result is not None:
            outputs.append(CallOutput(site.result, RETURN_INDEX, spec.returns, spec.out is None))
    elements = []
    if spec.multi_qi is not None:
        for number, element in enumerate(site.multi_qi):
            found = _guid_argument(KIND_IID, spec.multi_qi[1], element, read_guid, database)
            elements.append(GuidArg(found.role, found.index, found.address, found.guid, found.info, found.text,
                                    found.progid, found.local, number))
    primary = next((o for o in outputs if o.primary), None)
    return ComCall(site, spec, tuple(guids), primary.arg if primary else None,
                   primary_interface if spec.primary_output is not None else None, tuple(outputs), tuple(elements),
                   produced)


TYPE_SOURCE_VIEW = "view"
TYPE_SOURCE_KNOWN = "known"
TYPE_SOURCE_FALLBACK = "fallback"
TYPE_SOURCE_NONE = "none"


def choose_interface_type(interface: Optional[str], existing: Collection[str], *,
                          fallback_to_iunknown: bool = True,
                          known: Container[str] = KNOWN_VTABLES) -> Tuple[Optional[str], str]:
    """The interface type for an out-pointer and where it comes from.

    A type the view already has wins (``view``), then a vtable of
    :data:`~.vtable.KNOWN_VTABLES` (``known``), then ``IUnknown`` when
    allowed (``fallback``: every COM interface starts with IUnknown's slots);
    otherwise ``(None, "none")``.
    """
    if interface and interface in existing:
        return interface, TYPE_SOURCE_VIEW
    if interface and interface in known:
        return interface, TYPE_SOURCE_KNOWN
    if fallback_to_iunknown:
        return "IUnknown", TYPE_SOURCE_FALLBACK
    return None, TYPE_SOURCE_NONE


def choose_variable_interface(interfaces: Sequence[str],
                              derives_from: Callable[[str, str], bool]) -> Tuple[Optional[str], str]:
    """One interface for a variable that receives several: ``(interface or None, note)``.

    When every interface is the same, or each one derives from (or is a base
    of) the most derived one, that most derived interface is used, since its
    vtable covers all the others.  Unrelated interfaces leave the variable
    untyped with a ``conflicting interfaces`` note.
    """
    distinct: List[str] = []
    for interface in interfaces:
        if interface and interface not in distinct:
            distinct.append(interface)
    if not distinct:
        return None, ""
    if len(distinct) == 1:
        return distinct[0], ""
    most = max(distinct, key=lambda name: sum(derives_from(name, other) for other in distinct))
    if all(derives_from(most, other) for other in distinct):
        return most, f"also receives {', '.join(n for n in distinct if n != most)}"
    return None, f"conflicting interfaces {' / '.join(distinct)}; not typed"


def role_of_parameter(type_name: str, name: str) -> str:
    """The GUID role of a method parameter of type ``REFIID``/``REFCLSID``/``REFGUID`` named ``name``."""
    lowered = name.lower()
    if "service" in lowered or lowered in ("sid", "guidsid"):
        return ROLE_SID
    if type_name == "REFCLSID" or "clsid" in lowered:
        return KIND_CLSID
    if type_name == "REFIID" or "iid" in lowered:
        return KIND_IID
    return KIND_GUID


def method_spec(vtable: InterfaceVTable, method: VTableMethod, *,
                interfaces: Container[str] = KNOWN_VTABLES) -> Optional[ApiSpec]:
    """The roles of a vtable method call (arguments counted with ``This`` at position 0), or ``None`` when the
    method has neither GUID parameters nor interface out-parameters.  Slot 0 is :data:`QUERY_INTERFACE`."""
    if method.index == 0 and method.name == "QueryInterface":
        return HANDWRITTEN_SPECS[QUERY_INTERFACE]
    guids = [(role_of_parameter(type_name, method.params[position][1]), position + 1)
             for position, type_name in method.guid_parameters()]
    outputs = method.outputs(interfaces)
    if not guids and not outputs:
        return None
    primary = outputs[0] if outputs else None
    iid = primary.riid + 1 if primary is not None and primary.riid is not None else None
    roles: Dict[str, Optional[int]] = {"clsid": None, "libid": None, "service": None}
    extra = []
    for role, position in guids:
        key = {KIND_CLSID: "clsid", KIND_LIBID: "libid", ROLE_SID: "service"}.get(role)
        if position == iid:
            continue
        if key is not None and roles[key] is None:
            roles[key] = position
        else:
            extra.append((role, position))
    if iid is None:
        iid_positions = [p for role, p in extra if role == KIND_IID]
        if iid_positions:
            iid = iid_positions[0]
            extra = [(r, p) for r, p in extra if p != iid]
    return ApiSpec(f"{vtable.name}::{method.name}", clsid=roles["clsid"], iid=iid, libid=roles["libid"],
                   out=primary.index + 1 if primary is not None else None,
                   out_interface=primary.interface if primary is not None else None, service=roles["service"],
                   extra_guids=tuple(extra), extra_outs=tuple((o.index + 1, o.interface) for o in outputs[1:]
                                                              if o.interface is not None),
                   kind=KIND_METHOD, names=("This",) + tuple(name for _type, name in method.params))


def derive_wrapper_spec(call: ComCall, name: str) -> Optional[ApiSpec]:
    """The spec of a function ``name`` that passes its own parameters on to ``call``.

    Every GUID argument and the out-pointer of ``call`` that is one of the
    function's parameters (:data:`ARG_PARAM`) is mapped to that parameter's
    position.  ``None`` when neither a GUID argument nor the out-pointer is a
    parameter.  When the IID is fixed inside the wrapper but the out-pointer
    is a parameter, the interface becomes the wrapper's fixed out-interface.
    """
    args = call.site.args
    spec = call.spec

    def param(index: Optional[int]) -> Optional[int]:
        if index is None or index >= len(args):
            return None
        arg = args[index]
        return arg.value if arg.kind == ARG_PARAM and 0 <= arg.value < MAX_ARGS else None

    out = param(spec.out)
    clsid, iid, libid, service = param(spec.clsid), param(spec.iid), param(spec.libid), param(spec.service)
    extra = tuple((role, param(index)) for role, index in spec.extra_guids if param(index) is not None)
    if out is None and clsid is None and iid is None and libid is None and service is None and not extra:
        return None
    out_interface = spec.out_interface
    if out is not None and iid is None and out_interface is None:
        out_interface = call.interface
    used = [i for i in (clsid, iid, libid, service, out) if i is not None] + [i for _r, i in extra]
    if len(used) != len(set(used)):
        return None  # one parameter in two roles: not a plain forwarding wrapper
    return ApiSpec(name, clsid=clsid, iid=iid, libid=libid, out=out, out_interface=out_interface, service=service,
                   extra_guids=extra, wraps=spec.name)  # type: ignore[arg-type]


def unique_calls(calls: Sequence[ComCall]) -> Tuple[ComCall, ...]:
    """One call per (address, API), in address order (the first one found wins)."""
    seen = set()
    result = []
    for call in sorted(calls, key=lambda c: (c.site.address, c.spec.name)):
        key = (call.site.address, call.spec.name)
        if key not in seen:
            seen.add(key)
            result.append(call)
    return tuple(result)
