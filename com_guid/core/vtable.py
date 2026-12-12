"""COM interface vtable layouts and their C definitions.

:data:`KNOWN_VTABLES` maps every COM interface of win32metadata (about 7,800,
loaded lazily from ``data/interfaces.json.gz``) to its complete vtable,
inherited slots included.  Seven interfaces that are common in Windows
malware and tooling are written out by hand (:data:`HANDWRITTEN_VTABLES`,
with the Windows API type names ``REFIID``/``BSTR``/``LPCWSTR``); they take
precedence over the generated entries, and the test suite checks them against
win32metadata.

:func:`generate_struct_def` and :func:`build_type_bundle` render the C
definitions that Binary Ninja's type parser accepts::

    struct IWbemLocator { struct IWbemLocatorVtbl* lpVtbl; };
    struct IWbemLocatorVtbl { HRESULT (__stdcall *QueryInterface)(struct IWbemLocator* This, ...); ... };

Named types such as ``HRESULT``, ``BSTR`` or ``RECT`` are referenced by name;
when a view does not know one, the bundle adds a definition: the hand-written
:data:`FALLBACK_TYPES` first, then the struct, union, enum and typedef
definitions that win32metadata provides (:class:`CatalogType`).
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from types import MappingProxyType
from typing import (Callable, Collection, Container, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional,
                    Sequence, Set, Tuple)

from .database import is_valid_name, read_bundled_file
from .errors import ParseError
from .guid import GUID
from .jsonio import decode_json

__all__ = [
    "COMMON_INTERFACES",
    "CatalogType",
    "DEFAULT_CALLING_CONVENTION",
    "FALLBACK_TYPES",
    "FallbackType",
    "HANDWRITTEN_VTABLES",
    "INTERFACES_FILE",
    "InterfaceCatalog",
    "InterfaceVTable",
    "KNOWN_VTABLES",
    "MethodOutput",
    "PRIMITIVE_TYPES",
    "TypeBundle",
    "VTableMethod",
    "abi_class",
    "base_type_name",
    "build_type_bundle",
    "fallback_bundle",
    "generate_struct_def",
    "interface_names",
    "referenced_types",
    "vtable_slots",
]

DEFAULT_CALLING_CONVENTION = "__stdcall"  # STDMETHODCALLTYPE
INTERFACES_FILE = "interfaces.json.gz"
INTERFACES_FORMAT = "com-guid-interfaces"
INTERFACES_VERSION = 1
MAX_INTERFACES_BYTES = 64 * 1024 * 1024
MAX_BASE_DEPTH = 64
_CALLING_CONVENTIONS = frozenset({"__stdcall", "__cdecl", "__fastcall", "__thiscall"})
_TYPE_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\**)")
_PARAM_FLAGS = frozenset("ock")
_GUID_REFERENCES = frozenset({"REFIID", "REFCLSID", "REFGUID"})

#: Built-in type names of Binary Ninja's C parser and their ABI size class.
PRIMITIVE_TYPES: Mapping[str, str] = MappingProxyType({
    "void": "void", "char": "1", "int8_t": "1", "uint8_t": "1", "int16_t": "2", "uint16_t": "2",
    "wchar16": "2", "int32_t": "4", "uint32_t": "4", "int64_t": "8", "uint64_t": "8", "float": "f4",
    "double": "f8",
})


@dataclass(frozen=True)
class FallbackType:
    """C text that defines ``name`` when a view lacks it."""

    name: str
    declaration: str
    abi: str
    defines: Tuple[str, ...]
    requires: Tuple[str, ...] = ()


def _struct(tag: str, alias: str, members: Sequence[str]) -> str:
    body = "".join(f"    {member};\n" for member in members)
    return f"struct {tag}\n{{\n{body}}};\ntypedef struct {tag} {alias};"


#: Fallback definitions in dependency order.  Sizes match the Windows SDK on x86 and x64.
FALLBACK_TYPES: Mapping[str, FallbackType] = MappingProxyType({f.name: f for f in (
    FallbackType("HRESULT", "typedef int32_t HRESULT;", "4", ("HRESULT",)),
    FallbackType("ULONG", "typedef uint32_t ULONG;", "4", ("ULONG",)),
    FallbackType("LONG", "typedef int32_t LONG;", "4", ("LONG",)),
    FallbackType("DWORD", "typedef uint32_t DWORD;", "4", ("DWORD",)),
    FallbackType("UINT", "typedef uint32_t UINT;", "4", ("UINT",)),
    FallbackType("LCID", "typedef uint32_t LCID;", "4", ("LCID",)),
    FallbackType("DISPID", "typedef int32_t DISPID;", "4", ("DISPID",)),
    FallbackType("WORD", "typedef uint16_t WORD;", "2", ("WORD",)),
    FallbackType("BOOL", "typedef int32_t BOOL;", "4", ("BOOL",)),
    FallbackType("VARIANT_BOOL", "typedef int16_t VARIANT_BOOL;", "2", ("VARIANT_BOOL",)),
    FallbackType("BG_JOB_TYPE", "typedef uint32_t BG_JOB_TYPE;", "4", ("BG_JOB_TYPE",)),
    FallbackType("BSTR", "typedef wchar16* BSTR;", "ptr", ("BSTR",)),
    FallbackType("LPOLESTR", "typedef wchar16* LPOLESTR;", "ptr", ("LPOLESTR",)),
    FallbackType("LPWSTR", "typedef wchar16* LPWSTR;", "ptr", ("LPWSTR",)),
    FallbackType("LPCWSTR", "typedef wchar16 const* LPCWSTR;", "ptr", ("LPCWSTR",)),
    FallbackType("GUID", _struct("_GUID", "GUID", ("uint32_t Data1", "uint16_t Data2", "uint16_t Data3",
                                                  "uint8_t Data4[8]")), "struct:GUID", ("_GUID", "GUID")),
    FallbackType("REFIID", "typedef GUID const* REFIID;", "ptr", ("REFIID",), ("GUID",)),
    FallbackType("REFCLSID", "typedef GUID const* REFCLSID;", "ptr", ("REFCLSID",), ("GUID",)),
    FallbackType("REFGUID", "typedef GUID const* REFGUID;", "ptr", ("REFGUID",), ("GUID",)),
    # VARIANT: 16 bytes on x86, 24 on x64 (the union's largest member is two pointers).
    FallbackType("VARIANT", _struct("tagVARIANT", "VARIANT", ("uint16_t vt", "uint16_t wReserved1",
                                                            "uint16_t wReserved2", "uint16_t wReserved3",
                                                            "void* data[2]")), "struct:VARIANT",
                 ("tagVARIANT", "VARIANT")),
    FallbackType("DISPPARAMS", _struct("tagDISPPARAMS", "DISPPARAMS", ("VARIANT* rgvarg", "DISPID* rgdispidNamedArgs",
                                                                      "UINT cArgs", "UINT cNamedArgs")),
                 "struct:DISPPARAMS", ("tagDISPPARAMS", "DISPPARAMS"), ("VARIANT", "DISPID", "UINT")),
    FallbackType("EXCEPINFO", _struct("tagEXCEPINFO", "EXCEPINFO", ("WORD wCode", "WORD wReserved", "BSTR bstrSource",
                                                                   "BSTR bstrDescription", "BSTR bstrHelpFile",
                                                                   "DWORD dwHelpContext", "void* pvReserved",
                                                                   "void* pfnDeferredFillIn", "HRESULT scode")),
                 "struct:EXCEPINFO", ("tagEXCEPINFO", "EXCEPINFO"), ("WORD", "BSTR", "DWORD", "HRESULT")),
    # MULTI_QI (objidl.h): the IID to ask for, the interface pointer returned and the HRESULT of that request.
    FallbackType("MULTI_QI", _struct("tagMULTI_QI", "MULTI_QI", ("GUID const* pIID", "void* pItf", "HRESULT hr")),
                 "struct:MULTI_QI", ("tagMULTI_QI", "MULTI_QI"), ("GUID", "HRESULT")),
    # PROPERTYKEY (wtypes.h): a property set's format ID and the property ID within it (20 bytes).
    FallbackType("PROPERTYKEY", _struct("_tagpropertykey", "PROPERTYKEY", ("GUID fmtid", "uint32_t pid")),
                 "struct:PROPERTYKEY", ("_tagpropertykey", "PROPERTYKEY"), ("GUID",)),
)})


def base_type_name(type_text: str) -> Tuple[str, int]:
    """``"IWbemServices**"`` -> ``("IWbemServices", 2)``; :class:`ValueError` for other syntax."""
    match = _TYPE_RE.fullmatch(type_text) if isinstance(type_text, str) else None
    if match is None:
        raise ValueError(f"unsupported C type {type_text!r} (expected a name followed by '*'s)")
    return match.group(1), len(match.group(2))


# ---------------------------------------------------------------------------- catalog types


@dataclass(frozen=True)
class CatalogType:
    """A named type of win32metadata: ``typedef`` (enums, native typedefs, function pointers) of ``target``,
    or a ``struct``/``union`` with ``members`` ``(type, name, array count)`` and ``packing`` (0: natural)."""

    name: str
    kind: str
    target: str = ""
    members: Tuple[Tuple[str, str, int], ...] = ()
    packing: int = 0

    def __post_init__(self) -> None:
        if not is_valid_name(self.name):
            raise ValueError(f"bad type name {self.name!r}")
        if self.kind == "typedef":
            base_type_name(self.target)
            if self.members:
                raise ValueError(f"typedef {self.name} has members")
        elif self.kind in ("struct", "union"):
            members = tuple(tuple(m) for m in self.members)
            object.__setattr__(self, "members", members)
            if not members:
                raise ValueError(f"{self.kind} {self.name} has no members")
            names = set()
            for member in members:
                if len(member) != 3:
                    raise ValueError(f"member {member!r} of {self.name} is not (type, name, count)")
                base_type_name(member[0])
                count = member[2]
                if not is_valid_name(member[1]) or member[1] in names:
                    raise ValueError(f"bad or duplicate member name {member[1]!r} in {self.name}")
                if not isinstance(count, int) or isinstance(count, bool) or not 0 <= count <= 1 << 20:
                    raise ValueError(f"bad array count {count!r} in {self.name}")
                names.add(member[1])
            if self.packing not in (0, 1, 2, 4, 8, 16):
                raise ValueError(f"bad packing {self.packing!r} of {self.name}")
        else:
            raise ValueError(f"unknown type kind {self.kind!r}")

    @property
    def is_record(self) -> bool:
        return self.kind != "typedef"


def abi_class(type_text: str, types: Optional[Mapping[str, CatalogType]] = None) -> str:
    """Size class of a C type of this module: ``ptr``, ``1``/``2``/``4``/``8``, ``void`` or ``struct:NAME``.

    Names that are neither primitive nor in :data:`FALLBACK_TYPES` (nor, with
    ``types``, catalog types) are interfaces, which only appear behind pointers.
    """
    for _depth in range(MAX_BASE_DEPTH):
        name, stars = base_type_name(type_text)
        if stars:
            return "ptr"
        if name in PRIMITIVE_TYPES:
            return PRIMITIVE_TYPES[name]
        if name in FALLBACK_TYPES:
            return FALLBACK_TYPES[name].abi
        found = types.get(name) if types is not None else None
        if found is None:
            raise ValueError(f"interface {name} passed by value")
        if found.is_record:
            return f"struct:{name}"
        type_text = found.target
    raise ValueError(f"typedef chain of {type_text!r} is too long")


# ---------------------------------------------------------------------------- methods and vtables


@dataclass(frozen=True)
class MethodOutput:
    """An out-parameter of a method that receives an interface pointer.

    ``index`` is the parameter position without ``This``; ``interface`` is the
    fixed interface of an ``IFoo**`` parameter, ``riid`` the position of the
    IID parameter that names the interface of a ``void**`` one.
    """

    index: int
    interface: Optional[str] = None
    riid: Optional[int] = None


@dataclass(frozen=True)
class VTableMethod:
    """One vtable slot: ``ret_type (*name)(This, params...)``; ``params`` exclude ``This``.

    ``flags`` is empty (hand-written methods) or holds one string per
    parameter with ``o`` (``[Out]``), ``c`` (``[ComOutPtr]``) and ``k``
    (``[Const]``) from win32metadata.
    """

    index: int
    name: str
    ret_type: str
    params: Tuple[Tuple[str, str], ...] = ()
    flags: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.index, int) or isinstance(self.index, bool) or self.index < 0:
            raise ValueError(f"bad vtable index {self.index!r}")
        if not is_valid_name(self.name):
            raise ValueError(f"bad method name {self.name!r}")
        base_type_name(self.ret_type)
        params = tuple(tuple(p) for p in self.params)
        object.__setattr__(self, "params", params)
        names = set()
        for param in params:
            if len(param) != 2:
                raise ValueError(f"parameter {param!r} of {self.name} is not (type, name)")
            base_type_name(param[0])
            if not is_valid_name(param[1]) or param[1] == "This" or param[1] in names:
                raise ValueError(f"bad or duplicate parameter name {param[1]!r} in {self.name}")
            names.add(param[1])
        flags = tuple(self.flags)
        object.__setattr__(self, "flags", flags)
        if flags and (len(flags) != len(params) or
                      not all(isinstance(f, str) and set(f) <= _PARAM_FLAGS for f in flags)):
            raise ValueError(f"flags of {self.name} must be one string of 'o', 'c', 'k' per parameter")

    def offset(self, pointer_size: int) -> int:
        """Byte offset of the slot in the vtable."""
        return self.index * pointer_size

    def renamed(self, index: int, name: str) -> "VTableMethod":
        return VTableMethod(index, name, self.ret_type, self.params, self.flags)

    def outputs(self, interfaces: Container[str]) -> Tuple[MethodOutput, ...]:
        """The parameters that receive interface pointers (see :class:`MethodOutput`).

        ``IFoo**`` parameters (``IFoo`` in ``interfaces``) marked ``[Out]``,
        and ``void**`` parameters marked ``[ComOutPtr]`` after an IID
        parameter.  Without flags (hand-written methods) every ``IFoo**`` and
        every ``void**`` after an IID parameter counts.
        """
        found = []
        riid: Optional[int] = None
        for position, (type_text, _name) in enumerate(self.params):
            name, stars = base_type_name(type_text)
            flags = self.flags[position] if self.flags else None
            if name == "REFIID" and stars == 0:
                riid = position
            elif name == "void" and stars == 2 and riid is not None and (flags is None or "c" in flags
                                                                         or "o" in flags):
                found.append(MethodOutput(position, None, riid))
            elif stars == 2 and name in interfaces and (flags is None or "o" in flags):
                found.append(MethodOutput(position, name, None))
        return tuple(found)

    def guid_parameters(self) -> Tuple[Tuple[int, str], ...]:
        """``(position, spelling)`` of the ``REFIID``/``REFCLSID``/``REFGUID`` parameters."""
        return tuple((position, base_type_name(t)[0]) for position, (t, _n) in enumerate(self.params)
                     if base_type_name(t) in (("REFIID", 0), ("REFCLSID", 0), ("REFGUID", 0)))


@dataclass(frozen=True)
class InterfaceVTable:
    """A complete vtable: ``methods`` covers every slot from 0, inherited ones included."""

    name: str
    methods: Tuple[VTableMethod, ...]
    base: Optional[str] = None
    iid: Optional[GUID] = None

    def __post_init__(self) -> None:
        if not is_valid_name(self.name):
            raise ValueError(f"bad interface name {self.name!r}")
        methods = tuple(self.methods)
        object.__setattr__(self, "methods", methods)
        if [m.index for m in methods] != list(range(len(methods))):
            raise ValueError(f"{self.name}: vtable slots must be numbered 0..{len(methods) - 1} in order")
        if len({m.name for m in methods}) != len(methods):
            raise ValueError(f"{self.name}: duplicate method names")
        if self.iid is not None and not isinstance(self.iid, GUID):
            raise TypeError("iid must be a GUID")

    @property
    def vtbl_name(self) -> str:
        return f"{self.name}Vtbl"

    def method(self, name: str) -> Optional[VTableMethod]:
        return next((m for m in self.methods if m.name == name), None)

    def method_at_offset(self, offset: int, pointer_size: int) -> Optional[VTableMethod]:
        """The method whose slot starts at ``offset`` bytes into the vtable."""
        if pointer_size <= 0 or offset < 0 or offset % pointer_size:
            return None
        index = offset // pointer_size
        return self.methods[index] if index < len(self.methods) else None


def _derive(name: str, base: Optional[InterfaceVTable], iid: str,
            own: Sequence[Tuple[str, str, Sequence[Tuple[str, str]]]]) -> InterfaceVTable:
    inherited = base.methods if base is not None else ()
    added = tuple(VTableMethod(len(inherited) + i, method, ret, tuple(params))
                  for i, (method, ret, params) in enumerate(own))
    return InterfaceVTable(name, inherited + added, base.name if base is not None else None, GUID.from_string(iid))


_IUNKNOWN = _derive("IUnknown", None, "00000000-0000-0000-C000-000000000046", (
    ("QueryInterface", "HRESULT", (("REFIID", "riid"), ("void**", "ppvObject"))),
    ("AddRef", "ULONG", ()),
    ("Release", "ULONG", ()),
))
_IDISPATCH = _derive("IDispatch", _IUNKNOWN, "00020400-0000-0000-C000-000000000046", (
    ("GetTypeInfoCount", "HRESULT", (("UINT*", "pctinfo"),)),
    ("GetTypeInfo", "HRESULT", (("UINT", "iTInfo"), ("LCID", "lcid"), ("ITypeInfo**", "ppTInfo"))),
    ("GetIDsOfNames", "HRESULT", (("REFIID", "riid"), ("LPOLESTR*", "rgszNames"), ("UINT", "cNames"),
                                  ("LCID", "lcid"), ("DISPID*", "rgDispId"))),
    ("Invoke", "HRESULT", (("DISPID", "dispIdMember"), ("REFIID", "riid"), ("LCID", "lcid"), ("WORD", "wFlags"),
                           ("DISPPARAMS*", "pDispParams"), ("VARIANT*", "pVarResult"),
                           ("EXCEPINFO*", "pExcepInfo"), ("UINT*", "puArgErr"))),
))
_ICLASSFACTORY = _derive("IClassFactory", _IUNKNOWN, "00000001-0000-0000-C000-000000000046", (
    ("CreateInstance", "HRESULT", (("IUnknown*", "pUnkOuter"), ("REFIID", "riid"), ("void**", "ppvObject"))),
    ("LockServer", "HRESULT", (("BOOL", "fLock"),)),
))
_IWBEMLOCATOR = _derive("IWbemLocator", _IUNKNOWN, "DC12A687-737F-11CF-884D-00AA004B2E24", (
    ("ConnectServer", "HRESULT", (("BSTR", "strNetworkResource"), ("BSTR", "strUser"), ("BSTR", "strPassword"),
                                  ("BSTR", "strLocale"), ("LONG", "lSecurityFlags"), ("BSTR", "strAuthority"),
                                  ("IWbemContext*", "pCtx"), ("IWbemServices**", "ppNamespace"))),
))
_CTX = ("IWbemContext*", "pCtx")
_FLAGS = ("LONG", "lFlags")
_SINK = ("IWbemObjectSink*", "pResponseHandler")
_RESULT = ("IWbemCallResult**", "ppCallResult")
_IWBEMSERVICES = _derive("IWbemServices", _IUNKNOWN, "9556DC99-828C-11CF-A37E-00AA003240C7", (
    ("OpenNamespace", "HRESULT", (("BSTR", "strNamespace"), _FLAGS, _CTX, ("IWbemServices**", "ppWorkingNamespace"),
                                  ("IWbemCallResult**", "ppResult"))),
    ("CancelAsyncCall", "HRESULT", (("IWbemObjectSink*", "pSink"),)),
    ("QueryObjectSink", "HRESULT", (_FLAGS, ("IWbemObjectSink**", "ppResponseHandler"))),
    ("GetObject", "HRESULT", (("BSTR", "strObjectPath"), _FLAGS, _CTX, ("IWbemClassObject**", "ppObject"), _RESULT)),
    ("GetObjectAsync", "HRESULT", (("BSTR", "strObjectPath"), _FLAGS, _CTX, _SINK)),
    ("PutClass", "HRESULT", (("IWbemClassObject*", "pObject"), _FLAGS, _CTX, _RESULT)),
    ("PutClassAsync", "HRESULT", (("IWbemClassObject*", "pObject"), _FLAGS, _CTX, _SINK)),
    ("DeleteClass", "HRESULT", (("BSTR", "strClass"), _FLAGS, _CTX, _RESULT)),
    ("DeleteClassAsync", "HRESULT", (("BSTR", "strClass"), _FLAGS, _CTX, _SINK)),
    ("CreateClassEnum", "HRESULT", (("BSTR", "strSuperclass"), _FLAGS, _CTX, ("IEnumWbemClassObject**", "ppEnum"))),
    ("CreateClassEnumAsync", "HRESULT", (("BSTR", "strSuperclass"), _FLAGS, _CTX, _SINK)),
    ("PutInstance", "HRESULT", (("IWbemClassObject*", "pInst"), _FLAGS, _CTX, _RESULT)),
    ("PutInstanceAsync", "HRESULT", (("IWbemClassObject*", "pInst"), _FLAGS, _CTX, _SINK)),
    ("DeleteInstance", "HRESULT", (("BSTR", "strObjectPath"), _FLAGS, _CTX, _RESULT)),
    ("DeleteInstanceAsync", "HRESULT", (("BSTR", "strObjectPath"), _FLAGS, _CTX, _SINK)),
    ("CreateInstanceEnum", "HRESULT", (("BSTR", "strFilter"), _FLAGS, _CTX, ("IEnumWbemClassObject**", "ppEnum"))),
    ("CreateInstanceEnumAsync", "HRESULT", (("BSTR", "strFilter"), _FLAGS, _CTX, _SINK)),
    ("ExecQuery", "HRESULT", (("BSTR", "strQueryLanguage"), ("BSTR", "strQuery"), _FLAGS, _CTX,
                              ("IEnumWbemClassObject**", "ppEnum"))),
    ("ExecQueryAsync", "HRESULT", (("BSTR", "strQueryLanguage"), ("BSTR", "strQuery"), _FLAGS, _CTX, _SINK)),
    ("ExecNotificationQuery", "HRESULT", (("BSTR", "strQueryLanguage"), ("BSTR", "strQuery"), _FLAGS, _CTX,
                                          ("IEnumWbemClassObject**", "ppEnum"))),
    ("ExecNotificationQueryAsync", "HRESULT", (("BSTR", "strQueryLanguage"), ("BSTR", "strQuery"), _FLAGS, _CTX,
                                               _SINK)),
    ("ExecMethod", "HRESULT", (("BSTR", "strObjectPath"), ("BSTR", "strMethodName"), _FLAGS, _CTX,
                               ("IWbemClassObject*", "pInParams"), ("IWbemClassObject**", "ppOutParams"), _RESULT)),
    ("ExecMethodAsync", "HRESULT", (("BSTR", "strObjectPath"), ("BSTR", "strMethodName"), _FLAGS, _CTX,
                                    ("IWbemClassObject*", "pInParams"), _SINK)),
))
_ITASKSERVICE = _derive("ITaskService", _IDISPATCH, "2FABA4C7-4DA9-4013-9697-20CC3FD40F85", (
    ("GetFolder", "HRESULT", (("BSTR", "path"), ("ITaskFolder**", "ppFolder"))),
    ("GetRunningTasks", "HRESULT", (("LONG", "flags"), ("IRunningTaskCollection**", "ppRunningTasks"))),
    ("NewTask", "HRESULT", (("DWORD", "flags"), ("ITaskDefinition**", "ppDefinition"))),
    ("Connect", "HRESULT", (("VARIANT", "serverName"), ("VARIANT", "user"), ("VARIANT", "domain"),
                            ("VARIANT", "password"))),
    ("get_Connected", "HRESULT", (("VARIANT_BOOL*", "pConnected"),)),
    ("get_TargetServer", "HRESULT", (("BSTR*", "pServer"),)),
    ("get_ConnectedUser", "HRESULT", (("BSTR*", "pUser"),)),
    ("get_ConnectedDomain", "HRESULT", (("BSTR*", "pDomain"),)),
    ("get_HighestVersion", "HRESULT", (("DWORD*", "pVersion"),)),
))
_IBACKGROUNDCOPYMANAGER = _derive("IBackgroundCopyManager", _IUNKNOWN, "5CE34C0D-0DC9-4C1F-897C-DAA1B78CEE7C", (
    ("CreateJob", "HRESULT", (("LPCWSTR", "DisplayName"), ("BG_JOB_TYPE", "Type"), ("GUID*", "pJobId"),
                              ("IBackgroundCopyJob**", "ppJob"))),
    ("GetJob", "HRESULT", (("REFGUID", "jobID"), ("IBackgroundCopyJob**", "ppJob"))),
    ("EnumJobs", "HRESULT", (("DWORD", "dwFlags"), ("IEnumBackgroundCopyJobs**", "ppEnum"))),
    ("GetErrorDescription", "HRESULT", (("HRESULT", "hResult"), ("DWORD", "LanguageId"),
                                        ("LPWSTR*", "pErrorDescription"))),
))

#: The hand-written vtables (Windows API type names); they win over the generated catalog.
HANDWRITTEN_VTABLES: Mapping[str, InterfaceVTable] = MappingProxyType({v.name: v for v in (
    _IUNKNOWN, _IDISPATCH, _ICLASSFACTORY, _IWBEMLOCATOR, _IWBEMSERVICES, _ITASKSERVICE, _IBACKGROUNDCOPYMANAGER,
)})

#: Interfaces that "Define Common Interface Types" defines: the hand-written ones and the interfaces their
#: methods most often hand out.
COMMON_INTERFACES: Tuple[str, ...] = (
    "IUnknown", "IDispatch", "IClassFactory", "IWbemLocator", "IWbemServices", "IEnumWbemClassObject",
    "IWbemClassObject", "ITaskService", "ITaskFolder", "ITaskDefinition", "IRegisteredTask",
    "IBackgroundCopyManager", "IBackgroundCopyJob", "IShellLinkW", "IPersistFile", "IStream", "IFileOperation",
    "IShellItem", "IServiceProvider",
)


# ---------------------------------------------------------------------------- the generated catalog


class InterfaceCatalog(Mapping[str, InterfaceVTable]):
    """Read-only mapping interface name -> complete :class:`InterfaceVTable`.

    The document (see ``tools/gen_guid_db.py --interfaces``) is loaded on
    first use through ``loader``; vtables are built on demand, with the
    inherited slots of the base chain flattened in, and cached.  Entries of
    ``overrides`` (the hand-written vtables) replace generated ones, also as
    bases.  :class:`ParseError` reports a malformed document.

    The first use may come from several threads at once (two analyses in the
    background, a command on the main thread): the document is loaded once,
    under a lock, and ``_raw`` is published only after everything else it
    stands for, so a thread that sees it loaded sees a complete catalog.
    """

    def __init__(self, loader: Optional[Callable[[], object]] = None, *,
                 overrides: Mapping[str, InterfaceVTable] = HANDWRITTEN_VTABLES) -> None:
        self._loader = loader
        self._overrides = dict(overrides)
        self._raw: Optional[Dict[str, tuple]] = None
        self._types: Optional[Dict[str, CatalogType]] = None
        self._by_iid: Optional[Dict[GUID, str]] = None
        self._built: Dict[str, InterfaceVTable] = {}
        self.source = ""
        self._error: Optional[str] = None
        self._lock = threading.Lock()

    @property
    def error(self) -> Optional[str]:
        """Why the generated data could not be loaded (``None`` when it loaded or there is none)."""
        self._load()
        return self._error

    @classmethod
    def from_document(cls, document: object, **kwargs) -> "InterfaceCatalog":
        return cls(lambda: document, **kwargs)

    # -- loading

    def _load(self) -> Dict[str, tuple]:
        loaded = self._raw
        if loaded is not None:
            return loaded
        with self._lock:
            if self._raw is not None:  # another thread loaded it while this one waited
                return self._raw
            raw: Dict[str, tuple] = {}
            types: Dict[str, CatalogType] = {}
            source = ""
            error: Optional[str] = None
            if self._loader is not None:
                try:
                    document = self._loader()
                    raw, types, source = _parse_interfaces(document)
                except (OSError, ParseError) as exc:  # keep the hand-written vtables usable
                    error = str(exc)
                    raw, types, source = {}, {}, ""
            by_iid: Dict[GUID, str] = {}
            for name in sorted(raw):
                iid = raw[name][1]
                if iid is not None:
                    by_iid.setdefault(iid, name)
            for vtable in self._overrides.values():
                iid = vtable.iid
                if iid is not None:
                    by_iid[iid] = vtable.name
            self._types = types
            self._by_iid = by_iid
            self._error = error
            self.source = source
            self._raw = raw  # last: readers that see it loaded see everything above
            return raw

    @property
    def types(self) -> Mapping[str, CatalogType]:
        """The named types (structs, unions, typedefs) the generated signatures use."""
        self._load()
        return MappingProxyType(self._types)  # type: ignore[arg-type]

    def name_for_iid(self, iid: Optional[GUID]) -> Optional[str]:
        """The C name of the interface with this IID (``None`` if the catalog has none)."""
        self._load()
        return self._by_iid.get(iid) if iid is not None else None  # type: ignore[union-attr]

    # -- the mapping

    def __getitem__(self, name: str) -> InterfaceVTable:
        found = self._build(name, 0)
        if found is None:
            raise KeyError(name)
        return found

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and (name in self._overrides or name in self._load())

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(set(self._overrides) | set(self._load())))

    def __len__(self) -> int:
        return len(set(self._overrides) | set(self._load()))

    def _build(self, name: str, depth: int) -> Optional[InterfaceVTable]:
        if not isinstance(name, str):
            return None
        if name in self._overrides:
            return self._overrides[name]
        if name in self._built:
            return self._built[name]
        raw = self._load().get(name)
        if raw is None:
            return None
        if depth > MAX_BASE_DEPTH:
            raise ParseError(f"base interface chain of {name} is too deep (or circular)")
        base_name, iid, own = raw
        base = self._build(base_name, depth + 1) if base_name else None
        if base_name and base is None:
            raise ParseError(f"interface {name} derives from the unknown interface {base_name}")
        inherited = base.methods if base is not None else ()
        taken = {m.name for m in inherited}
        methods = list(inherited)
        for method in own:
            method_name, number = method.name, 2
            while method_name in taken:  # a method name that a base interface uses already (C++ overloads)
                method_name = f"{method.name}{number}"
                number += 1
            taken.add(method_name)
            methods.append(method.renamed(len(methods), method_name))
        vtable = InterfaceVTable(name, tuple(methods), base.name if base is not None else None, iid)
        self._built[name] = vtable
        return vtable

    def derives_from(self, name: str, ancestor: str) -> bool:
        """True when ``ancestor`` is ``name`` or one of its base interfaces."""
        current: Optional[str] = name
        for _depth in range(MAX_BASE_DEPTH + 1):
            if current is None:
                return False
            if current == ancestor:
                return True
            vtable = self._build(current, 0)
            current = vtable.base if vtable is not None else None
        return False


def _parse_interfaces(document: object) -> Tuple[Dict[str, tuple], Dict[str, CatalogType], str]:
    if not isinstance(document, dict) or document.get("format") != INTERFACES_FORMAT:
        raise ParseError(f"not an interface database (format must be {INTERFACES_FORMAT!r})")
    if document.get("version") != INTERFACES_VERSION or type(document.get("version")) is not int:
        raise ParseError(f"unsupported interface database version {document.get('version')!r}")
    interfaces = document.get("interfaces")
    types = document.get("types")
    source = document.get("source", "")
    if not isinstance(interfaces, list) or not isinstance(types, list) or not isinstance(source, str):
        raise ParseError("interfaces and types must be lists and source a string")
    raw: Dict[str, tuple] = {}
    for number, entry in enumerate(interfaces):
        try:
            name, base, iid_text, methods = entry
            if not (is_valid_name(name) and isinstance(base, str) and isinstance(iid_text, str)
                    and isinstance(methods, list)) or (base and not is_valid_name(base)):
                raise ValueError("bad header")
            iid = GUID.from_string(iid_text) if iid_text else None
            own = []
            for position, (method_name, ret, params) in enumerate(methods):
                if not isinstance(params, list):
                    raise ValueError("bad parameter list")
                if not all(isinstance(p, list) and len(p) == 3 for p in params):
                    raise ValueError("bad parameter entry")
                own.append(VTableMethod(position, method_name, ret, tuple((p[0], p[1]) for p in params),
                                        tuple(p[2] for p in params)))
        except (TypeError, ValueError, LookupError) as exc:  # ParseError is a ValueError; LookupError: Index/Key
            raise ParseError(f"interface entry {number}: {exc}") from None
        if name in raw:
            raise ParseError(f"interface {name} is listed twice")
        raw[name] = (base, iid, tuple(own))
    catalog: Dict[str, CatalogType] = {}
    for number, entry in enumerate(types):
        try:
            if not isinstance(entry, list) or len(entry) < 3:
                raise ValueError("bad entry")
            if entry[1] == "typedef" and len(entry) == 3:
                item = CatalogType(entry[0], "typedef", entry[2])
            elif len(entry) == 4 and isinstance(entry[3], list):
                item = CatalogType(entry[0], entry[1], "", tuple(tuple(m) for m in entry[3]), entry[2])
            else:
                raise ValueError("bad entry")
        except (TypeError, ValueError) as exc:
            raise ParseError(f"type entry {number}: {exc}") from None
        catalog[item.name] = item
    return raw, catalog, source


def _bundled_interfaces() -> object:
    return decode_json(read_bundled_file(INTERFACES_FILE, MAX_INTERFACES_BYTES),
                       max_bytes=MAX_INTERFACES_BYTES, what="interface database")


#: Interface name -> complete vtable for every interface of win32metadata (read-only; loaded on first use).
KNOWN_VTABLES = InterfaceCatalog(_bundled_interfaces)


# ---------------------------------------------------------------------------- C rendering


def _named_types(vtables: Iterable[InterfaceVTable]) -> List[str]:
    names: List[str] = []
    seen: Set[str] = set()
    for vtable in vtables:
        for method in vtable.methods:
            for type_text in (method.ret_type,) + tuple(t for t, _n in method.params):
                name, _stars = base_type_name(type_text)
                if name not in PRIMITIVE_TYPES and name not in seen:
                    seen.add(name)
                    names.append(name)
    return names


def _catalog_of(types: Optional[Mapping[str, CatalogType]]) -> Mapping[str, CatalogType]:
    return types if types is not None else {}


def interface_names(vtables: Iterable[InterfaceVTable],
                    types: Optional[Mapping[str, CatalogType]] = None) -> FrozenSet[str]:
    """Interfaces the vtables mention (themselves and the interfaces in their signatures)."""
    vtables = list(vtables)
    catalog = _catalog_of(types)
    mentioned = {name for name in _named_types(vtables) if name not in FALLBACK_TYPES and name not in catalog}
    return frozenset(mentioned | {v.name for v in vtables})


def _fallback_closure(names: Iterable[str]) -> List[str]:
    pending = list(names)
    closure: List[str] = []
    while pending:
        name = pending.pop()
        if name in FALLBACK_TYPES and name not in closure:
            closure.append(name)
            pending.extend(FALLBACK_TYPES[name].requires)
    return [name for name in FALLBACK_TYPES if name in closure]  # dependency order


def _catalog_names(type_texts: Iterable[str], catalog: Mapping[str, CatalogType]) -> List[str]:
    """Every catalog type that ``type_texts`` reach (through typedef targets and members), in visit order."""
    seen: List[str] = []
    seen_set: Set[str] = set()
    pending = [base_type_name(t)[0] for t in type_texts]
    while pending:
        name = pending.pop()
        if name in seen_set or name in FALLBACK_TYPES or name not in catalog:
            continue
        seen_set.add(name)
        seen.append(name)
        item = catalog[name]
        pending.extend(base_type_name(t)[0] for t in ([item.target] if not item.is_record else
                                                      [m[0] for m in item.members]))
    return seen


def referenced_types(vtables: Iterable[InterfaceVTable],
                     types: Optional[Mapping[str, CatalogType]] = None) -> FrozenSet[str]:
    """Every named type the C text of ``vtables`` can need or define.

    That is the fallback types with their dependencies and the names their
    definitions create (``_GUID``, ``tagVARIANT`` ...), the catalog types they
    reach, plus the interfaces.
    """
    vtables = list(vtables)
    named = _named_types(vtables)
    closure = _fallback_closure(named)
    created = {name for fallback in closure for name in FALLBACK_TYPES[fallback].defines}
    catalog = _catalog_names(named, _catalog_of(types))
    for name in catalog:
        item = _catalog_of(types)[name]
        texts = [item.target] if not item.is_record else [m[0] for m in item.members]
        closure += [n for n in _fallback_closure(base_type_name(t)[0] for t in texts) if n not in closure]
    created |= {name for fallback in closure for name in FALLBACK_TYPES[fallback].defines}
    return frozenset(closure) | frozenset(created) | frozenset(catalog) | interface_names(vtables, types)


def _fallback_text(name: str, existing: Container[str]) -> Tuple[str, Tuple[str, ...]]:
    """Definition of a missing fallback type; only the typedef when its struct tag already exists."""
    fallback = FALLBACK_TYPES[name]
    if len(fallback.defines) == 2 and fallback.defines[0] in existing:
        tag, alias = fallback.defines
        return f"typedef struct {tag} {alias};", (alias,)
    return fallback.declaration, fallback.defines


@dataclass(frozen=True)
class TypeBundle:
    """C source for Binary Ninja's type parser and the type names to define from its result, in order."""

    source: str
    defines: Tuple[str, ...]
    forward_declared: Tuple[str, ...] = ()


def _check_convention(calling_convention: Optional[str]) -> Optional[str]:
    if calling_convention is not None and calling_convention not in _CALLING_CONVENTIONS:
        raise ValueError(f"unsupported calling convention {calling_convention!r}")
    return calling_convention


class _Renderer:
    """Spells type names for one bundle and collects the definitions they need."""

    def __init__(self, interfaces: Collection[str], existing: Container[str], defined: Collection[str],
                 catalog: Mapping[str, CatalogType], define: bool) -> None:
        self.define = define
        self.interfaces = interfaces
        self.existing = existing
        self.defined = defined
        self.catalog = catalog
        self._exists: Dict[str, bool] = {}
        self.fallbacks: List[str] = []
        self.mentioned: Set[str] = set(defined)  # interfaces the text names
        self.records: Dict[str, str] = {}  # catalog struct/union name -> "struct"/"union" (forward declared)
        self.definitions: List[Tuple[str, str]] = []  # (name, C text) in dependency order
        self._done: Set[str] = set()
        self._active: Set[str] = set()

    def exists(self, name: str) -> bool:
        if name not in self._exists:
            self._exists[name] = name in self.existing
        return self._exists[name]

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.exists(name)

    def spell(self, type_text: str, *, full: bool) -> str:
        """C spelling of ``type_text``; ``full``: a struct passed by value (or a direct pointee) gets defined."""
        name, stars = base_type_name(type_text)
        pointer = "*" * stars
        if name in PRIMITIVE_TYPES:
            return type_text
        if name not in self.catalog and name not in FALLBACK_TYPES:  # an interface (only used behind pointers)
            self.mentioned.add(name)
            return f"struct {name}{pointer}" if name in self.defined or not self.exists(name) else type_text
        if name in FALLBACK_TYPES:
            if self.define and name not in self.fallbacks and not self.exists(name):
                self.fallbacks.append(name)
            return type_text
        item = self.catalog.get(name)
        if item is None or self.exists(name):
            return type_text
        if not item.is_record:
            if self.define:
                self._define(item)
            return type_text
        self.records[name] = item.kind
        if self.define and (full or not stars):
            self._define(item)
        return f"{item.kind} {name}{pointer}"

    def _define(self, item: CatalogType) -> None:
        if item.name in self._done or item.name in self._active:
            return
        self._active.add(item.name)
        try:
            if not item.is_record:
                target = self.spell(item.target, full=False)
                self.definitions.append((item.name, f"typedef {target} {item.name};"))
            else:
                lines = []
                for type_text, member, count in item.members:
                    spelled = self.spell(type_text, full=not base_type_name(type_text)[1])
                    lines.append(f"    {spelled} {member}{f'[{count}]' if count else ''};")
                text = f"{item.kind} {item.name}\n{{\n" + "\n".join(lines) + "\n};"
                if item.packing:
                    text = f"#pragma pack(push, {item.packing})\n{text}\n#pragma pack(pop)"
                self.definitions.append((item.name, text))
            self._done.add(item.name)
        finally:
            self._active.discard(item.name)


def _render_vtable(vtable: InterfaceVTable, calling_convention: Optional[str], renderer: _Renderer) -> str:
    this = f"struct {vtable.name}* This"
    lines = [f"struct {vtable.name}", "{", f"    struct {vtable.vtbl_name}* lpVtbl;", "};", "",
             f"struct {vtable.vtbl_name}", "{"]
    pointer = f"{calling_convention} *" if calling_convention else "*"
    for method in vtable.methods:
        params = [this] + [f"{renderer.spell(t, full=True)} {n}" for t, n in method.params]
        ret = renderer.spell(method.ret_type, full=True)
        lines.append(f"    {ret} ({pointer}{method.name})({', '.join(params)});")
    lines.append("};")
    return "\n".join(lines)


def build_type_bundle(vtables: Iterable[InterfaceVTable], *, calling_convention: Optional[str] = DEFAULT_CALLING_CONVENTION,
                      existing: Container[str] = (), fallbacks: bool = True,
                      types: Optional[Mapping[str, CatalogType]] = None) -> TypeBundle:
    """C definitions of ``vtables`` for a view that already has the types named in ``existing``.

    ``existing`` is only asked about names the text needs (it may be a lazy
    container).  With ``fallbacks``, definitions are prepended for every
    needed type the view lacks: from :data:`FALLBACK_TYPES`, else from the
    catalog ``types``: typedefs always, structs and unions when they are
    passed by value or are the direct pointee of a parameter (other structs
    are forward-declared).  Interfaces are written as ``struct Name`` and
    forward-declared, except interfaces of ``existing`` that are not defined
    here, which are referenced by their plain name.  Every interface given is
    defined, even when ``existing`` contains it.
    """
    vtables = list(vtables)
    _check_convention(calling_convention)
    seen = set()
    for vtable in vtables:
        if not isinstance(vtable, InterfaceVTable):
            raise TypeError(f"expected InterfaceVTable, not {type(vtable).__name__}")
        if vtable.name in seen:
            raise ValueError(f"interface {vtable.name} given twice")
        seen.add(vtable.name)
    defined = frozenset(seen)
    catalog = _catalog_of(types)
    interfaces = interface_names(vtables, catalog)
    renderer = _Renderer(interfaces, existing, defined, catalog, fallbacks)
    bodies = [_render_vtable(vtable, calling_convention, renderer) for vtable in vtables]
    chunks: List[str] = []
    defines: List[str] = []
    if fallbacks:
        for name in _fallback_closure(renderer.fallbacks):
            if name not in renderer.fallbacks and renderer.exists(name):
                continue  # a dependency the view already has
            text, created = _fallback_text(name, renderer)
            chunks.append(text)
            defines.extend(created)
    tags = sorted({name for name in renderer.mentioned if name in defined or not renderer.exists(name)} |
                  {v.vtbl_name for v in vtables})
    records = sorted(renderer.records.items())
    forward = [f"{kind} {name};" for name, kind in records] + [f"struct {tag};" for tag in tags]
    if forward:
        chunks.append("\n".join(forward))
    for name, text in renderer.definitions:
        chunks.append(text)
        defines.append(name)
    for vtable, body in zip(vtables, bodies):
        chunks.append(body)
        defines.extend((vtable.name, vtable.vtbl_name))
    declared = set(defines)
    forward_only = tuple(name for name in [n for n, _k in records] + tags if name not in declared)
    return TypeBundle("\n\n".join(chunks) + "\n" if chunks else "", tuple(defines), forward_only)


def generate_struct_def(vtable: InterfaceVTable, *, calling_convention: Optional[str] = DEFAULT_CALLING_CONVENTION,
                        existing: Iterable[str] = (), types: Optional[Mapping[str, CatalogType]] = None) -> str:
    """C definition of one interface and its vtable (no fallback typedefs; see :func:`build_type_bundle`)."""
    return build_type_bundle([vtable], calling_convention=calling_convention, existing=frozenset(existing),
                             fallbacks=False, types=types).source


def fallback_bundle(names: Iterable[str], *, existing: Iterable[str] = ()) -> TypeBundle:
    """Fallback definitions for ``names`` (and their dependencies) that are not in ``existing``."""
    existing_names = frozenset(existing)
    names = list(names)
    unknown = [n for n in names if n not in FALLBACK_TYPES]
    if unknown:
        raise ValueError(f"no fallback definition for {', '.join(sorted(unknown))}")
    texts: List[str] = []
    defines: List[str] = []
    for name in _fallback_closure(names):
        if name not in existing_names:
            text, created = _fallback_text(name, existing_names)
            texts.append(text)
            defines.extend(created)
    source = "\n\n".join(texts)
    return TypeBundle(source + "\n" if source else "", tuple(defines))


def vtable_slots(vtable: InterfaceVTable, pointer_size: int) -> Dict[int, str]:
    """``{byte offset: method name}`` of every slot."""
    return {method.offset(pointer_size): method.name for method in vtable.methods}

