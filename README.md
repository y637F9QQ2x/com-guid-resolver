# COM GUID Resolver

A Binary Ninja plugin that names the COM GUIDs in a binary (IIDs, CLSIDs,
LIBIDs, service IDs, known folder IDs, property keys and the other GUID
constants of the Windows SDK) and gives the interface pointers that COM
calls return their interface type, along whole call chains:

```
CoCreateInstance(CLSID_WbemLocator, IID_IWbemLocator)  -> pWbemLocator: IWbemLocator*
pWbemLocator->ConnectServer(...)                       -> pWbemServices: IWbemServices*
pWbemServices->ExecQuery(...)                          -> pEnumWbemClassObject: IEnumWbemClassObject*
pEnumWbemClassObject->Next(...)                        -> pWbemClassObject: IWbemClassObject*
```

Everything described below is implemented and covered by the test suite in
`tests/`.

## What a run does

**Plugins > COM GUID Resolver > Resolve GUIDs and COM Calls** runs as a
background task (cancellable; a cancelled run changes nothing, also while it
is applying) and makes all its changes in one undo step. **Preview GUIDs and
COM Calls (No Changes)** shows the same report without changing anything.

**Known GUIDs.** All readable segments are searched for the 16-byte in-memory
form of the 15,441 GUIDs of the bundled database (see below), at addresses
that are a multiple of the `alignment` setting (default 4, which is how
compilers place GUIDs). Each match becomes a data variable of type `IID`,
`CLSID` or `GUID` with a symbol such as `IID_IWbemLocator`,
`CLSID_WbemLocator`, `FOLDERID_Startup` or `SID_STopLevelBrowser`. A format
ID followed by a known property ID becomes a 20-byte `PROPERTYKEY` named
like `PKEY_Title`.

- Existing names (user, import, export or debug-information symbols) and data
  variables the user defined are never replaced. The plugin only renames
  symbols it created itself (it remembers them in the view's metadata), so
  re-running it updates its own names; see *Re-running* below for when it
  removes them.
- A second copy of the same GUID gets an address suffix
  (`IID_IUnknown_1400030a0`).
- Matches that lie inside a function are skipped.
- The null GUID is never matched.

**GUIDs in strings.** The view's strings are searched for GUIDs written as
text (`{8-4-4-4-12}` or `8-4-4-4-12`), such as the elevation moniker
`Elevation:Administrator!new:{3E5FC7F9-...}` or
`Software\Classes\CLSID\{...}\InprocServer32`. Strings with known GUIDs get a
comment like `[com-guid] CLSID_CMSTPLUA in string`; all of them are listed in
the report (setting `scanStrings`).

**COM calls.** Functions that reference a supported API or a found IID are
read at the MLIL level. Supported are about 1,100 functions:

- every exported function of win32metadata that takes a GUID (a CLSID, IID,
  LIBID, service ID, `FOLDERID_*` or any other `const GUID*`), or that hands
  out an interface pointer through an out-parameter or as its return value
  (1,106, generated; for example `CoCreateInstance`, `CoGetClassObject`,
  `CoGetObject`, `SHCreateItemFromParsingName`, `SHGetKnownFolderItem`,
  `SHGetKnownFolderPath`, `SHGetDesktopFolder`, `CoGetMalloc`,
  `CreateBindCtx`, `GetRunningObjectTable`, `CreateStreamOnHGlobal`,
  `SHCreateMemStream` (returns an `IStream*`), `StgCreateStorageEx`,
  `LoadTypeLib`, `GetErrorInfo`, `AccessibleObjectFromWindow`,
  `OleLoadPicture`, `CreateDXGIFactory1`, `D3D12CreateDevice`,
  `DWriteCreateFactory`, `D2D1CreateFactory`, `DirectInput8Create`,
  `MFGetService`, `RoGetActivationFactory`,
  `CoInternetCreateSecurityManager`);
- `CLSIDFromString`, `IIDFromString`, `CLSIDFromProgID(Ex)` and
  `DllGetClassObject` (hand-written, with 24 other hand-written specs that
  refine generated ones);
- `IUnknown::QueryInterface` (vtable slot 0) and the methods of every
  interface the plugin knows a type for.

Argument roles are CLSID, IID, LIBID, service ID (the `guidService` of
`IUnknown_QueryService`, `MFGetService` and `IServiceProvider::QueryService`)
and plain GUID; positions are checked against win32metadata in the tests.
A call of a function that only takes plain GUIDs (`SHGetKnownFolderPath`) is
listed only when one of its GUIDs could be read.

Calls are recognised through import-table slots, externs, thunks (also
chains of thunks) and symbols with these names, including decorated forms
such as `__imp_CoCreateInstance` or `_CoCreateInstance@20`, oleaut32 imports
by ordinal (`Ordinal_OLEAUT32_162` is `LoadRegTypeLib`), and function
pointers obtained with `GetProcAddress(h, "CoCreateInstance")`, stored in a
local or a global (in whole-view runs and in *Resolve COM Calls in Current
Function*, which looks up the globals the function calls through). Interface
methods are recognised as indirect calls through a vtable slot of an object
whose interface is known. The object can be a variable, a global
(`g_pTaskService->GetFolder`) or a structure member
(`this->m_pLocator->ConnectServer`). Its interface comes from an earlier call
in the same function (the analysis repeats until no new interface appears),
for a global also from a call in another function of the run (that function
is then analysed again), or from the types: the variable's type, the
global's data-variable type (such as the `ITaskService*` a previous run
gave `g_pTaskService`) or the type Binary Ninja gives the expression (a
member of a typed structure). `QueryInterface` additionally needs the object
whose vtable is used to be the call's `This` argument, and an IID that the
database knows or that is a well-formed GUID.

GUID arguments are read from:

- constant addresses (a GUID in `.rdata`);
- stack variables (`&clsid`), when the instructions that dominate the call
  fill them: 16 bytes copied from a global (also through a register or
  `memcpy`), immediate stores (4 + 2 + 2 + 8 bytes, two 8-byte or four 4-byte
  stores), or a preceding `CLSIDFromString`, `IIDFromString` or
  `CLSIDFromProgID` call. A ProgID is looked up in the database's ProgID table
  (`WScript.Shell` is `CLSID_WshShell`); the stack variable is named
  `clsid_WshShell` or, for an unknown ProgID, `clsid_Evil_Thing_1`;
- strings: the CLSID inside `CoGetObject`'s moniker;
- `MULTI_QI` arrays of `CoCreateInstanceEx`, `CoCreateInstanceFromApp` and
  `CoGetInstanceFromFile` (the `pIID` stored into each element on the stack,
  or the pointers of a global array). The array variable is typed
  `MULTI_QI[n]` and named `mqi`.

For each call:

- the GUIDs its arguments point to are named. A GUID that is not in the
  database is named after its role and value, e.g.
  `CLSID_12345678_9ABC_4DEF_8123_456789ABCDEF` (setting `nameUnknownGuids`).
  The all-zero GUID is shown as `IID_NULL` (`GUID_NULL` ...), as in
  `IDispatch::Invoke(IID_NULL)`, and is not given a symbol;
- a comment such as
  `[com-guid] CoCreateInstance(CLSID_WbemLocator, IID_IWbemLocator) -> IWbemLocator*`
  is written at the call (earlier `[com-guid]` lines are replaced, other
  comment text is kept). `-> IShellLinkW (typed as IUnknown*)` says that the
  IUnknown fallback type was used, `-> IFoo (not typed: <reason>)` that the
  out-pointer could not be typed. Method calls are commented only when they
  have GUID arguments or interface out-parameters (`Release` is not);
- a `COM call` tag is added (setting `tagCalls`), so the Tags pane lists every
  resolved call;
- the variable whose address is passed as the out-pointer is typed as a
  pointer to the interface and renamed after it (`pWbemLocator`); every
  interface out-parameter of a method, and the variable that receives an
  interface pointer returned as the call's value (`SHCreateMemStream`), is
  handled the same way. With `renameVariables` off the variables are typed
  but keep their names; this also applies to the GUID stack variables
  (`clsid_WbemLocator`), `MULTI_QI` arrays and wrapper parameters. An
  out-pointer
  that is a global address gets a data variable and a `g_pWbemLocator`
  symbol, but only when the address is mapped, pointer-aligned and in a
  writable (or at least not executable) segment. Variables the user defined
  are not changed. When one variable receives several interfaces, it is typed
  with the most derived one if they are related (`IUnknown`, then
  `IDispatch`: `IDispatch*`) and left untyped with a note if they are not;
- an out-pointer that is a field (`&this->m_pLocator`) is not typed, but the
  comment says `out: this+0x10 -> IWbemLocator*`, and the report suggests the
  struct member to type when `this` has a struct type.

The interface type comes from, in this order: a type of that name that the
view, its platform or its type libraries already have; the bundled vtable
(see below); otherwise `IUnknown*` (setting `fallbackIUnknown`), whose three
methods every COM interface starts with.

**Wrapper functions.** When a function passes its own parameters on as the
CLSID, IID or out-pointer of a COM call (`HRESULT Create(REFCLSID c, REFIID i,
void** pp) { return CoCreateInstance(c, 0, CLSCTX_ALL, i, pp); }`), its
parameters are typed `REFCLSID rclsid`, `REFIID riid`, `void** ppv`, and the
calls of it are resolved like calls of the API (two levels deep; setting
`resolveWrappers`). When the wrapper passes a constant IID itself
(`CreateLocator(void** pp)` calling `CoCreateInstance(..., &IID_IWbemLocator,
pp)`), the out-parameter is typed `IWbemLocator** ppWbemLocator`.

**Re-running.** The plugin records in the view's metadata what produced each
of its annotations: the database scan, a call (by address), or *Define GUID
Here*. A later run removes an annotation (symbol, data variable, comment line,
tag or variable type) only when it examined that origin again and no longer
found it: the scan of a whole-view run covers the addresses its alignment
reaches, and a call is examined again when its function was analysed with
the setting that finds it (`followInterfaceMethods` for methods,
`resolveWrappers` for wrapper calls). So a run with `resolveCalls` off, with
another alignment or with `nameUnknownGuids`, `typeVariables`, `commentCalls`
or `tagCalls` off removes nothing that came from calls, and a name a call gave
(`LIBID_QuartzNetTypeLib`) is not replaced by the scan's name. A symbol is
also removed when the bytes at its address are no longer the GUID it names;
definitions made with *Define GUID Here* or *Name GUID Here* stay until then.
When a call disappears (the code was patched), everything it annotated goes
with it.

**COM servers.** An exported `DllGetClassObject` gets the prototype
`HRESULT DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)` (and
`DllCanUnloadNow` its own), and the GUIDs it compares `rclsid` and `riid` with
(calls such as `IsEqualGUID(rclsid, &CLSID_X)` and inlined comparisons) are
named and commented: `[com-guid] rclsid == CLSID_MyServer`.

## Bundled interface types

The vtables of all 7,845 COM interfaces of win32metadata are bundled
(inherited methods included), with the types their methods use: when a
view lacks a type such as `RECT`, `WIN32_FIND_DATAW`, `VARIANT` or an enum,
its definition (struct, union, packing, enum size) is added from the same
metadata. Seven of the interfaces (`IUnknown`, `IDispatch`, `IClassFactory`,
`IWbemLocator`, `IWbemServices`, `ITaskService`, `IBackgroundCopyManager`) are
written out by hand with the type names of the Windows API documentation
(`REFIID`, `BSTR`, `LPCWSTR`); their method order, parameter names and
parameter sizes are compared with win32metadata by the tests, and every
generated interface is rendered and parsed by the test suite. They are
defined as C structures, for example:

```c
struct IWbemLocator
{
    struct IWbemLocatorVtbl* lpVtbl;
};

struct IWbemLocatorVtbl
{
    HRESULT (__stdcall *QueryInterface)(struct IWbemLocator* This, REFIID riid, void** ppvObject);
    ULONG (__stdcall *AddRef)(struct IWbemLocator* This);
    ULONG (__stdcall *Release)(struct IWbemLocator* This);
    HRESULT (__stdcall *ConnectServer)(struct IWbemLocator* This, BSTR strNetworkResource, BSTR strUser, BSTR strPassword, BSTR strLocale, LONG lSecurityFlags, BSTR strAuthority, struct IWbemContext* pCtx, struct IWbemServices** ppNamespace);
};
```

`__stdcall` is written for x86 views only. Windows types that a view lacks
(`REFIID` is missing from Binary Ninja's Windows platform types, for example)
are added from fallback definitions with the Windows SDK sizes (`VARIANT` is
16 bytes on x86 and 24 on x64). Interfaces that only appear behind pointers
are declared but not defined until they are needed. Existing types are never
redefined. Only the interfaces a run needs are defined.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`), or
clone this repository into the Binary Ninja user plugin folder
(`Plugins > Open Plugin Folder...`) and restart Binary Ninja. It needs Binary
Ninja build 10601 or later with Python 3 and no other packages.

## Commands

Under **Plugins > COM GUID Resolver**, and in the context menu of an address
or a function where noted:

| Command | Effect |
|---|---|
| Resolve GUIDs and COM Calls | Whole view, as a cancellable background task with a report; one undo step. |
| Preview GUIDs and COM Calls (No Changes) | The same analysis and report; nothing is changed. Each GUID row says what the run would do (typed and named, renamed from an outdated name of the plugin, existing name kept, no change), and each call row the variable and type an out-pointer would get, the IUnknown fallback, or why it cannot be typed. |
| Resolve COM Calls in Current Function | Function context menu: only the calls in this function and the GUIDs they use (always resolves calls, whatever `resolveCalls` says). |
| Identify GUID Here | Address context menu: which GUID, property key or GUID text is at this address. Changes nothing. |
| Define GUID Here | Address context menu: type the 16 bytes as a GUID and name them from the database (`GUID_<digits>` when unknown). Inside a function it asks first, since data there breaks the disassembly; existing names are kept, and the message says what was done. |
| Name GUID Here... | Address context menu: give the GUID a name of your own (IID, CLSID, LIBID or other GUID). It is saved in the first file of `databasePaths`; when there is none, the plugin asks for a file and adds it to the setting. The GUID is then defined like *Define GUID Here*; inside a function it asks first, and when it is not defined the message says why. |
| Define Common Interface Types | Define `IUnknown`, `IDispatch`, `IClassFactory`, the WMI, Task Scheduler, BITS and shell interfaces that runs typically hand out. |
| Define Interface Type... | Define any bundled interface, by name (`IShellLinkW`) or IID; suggests similar names when there is no exact match. |
| Search GUID Database... | Look up a GUID (any of the text forms below) or a part of a name; the report also lists matching property keys and where each GUID occurs in the current view, and says when only the first 100 results are shown. A valid GUID that the database does not know is still searched for in the view. The search of the view runs as a cancellable background task. |
| Show GUID Database Summary | Sources and sizes of the bundled and configured databases, including configured files that could not be loaded and why. |
| Remove COM GUID Resolver Annotations | Remove everything earlier runs wrote: the plugin's symbols and data variables, `[com-guid]` comment lines (other comment text is kept), the variables it typed or renamed, and the `COM call` tags. The interface and helper types it defined stay, since other annotations may use them, and so do the prototypes it gave an exported `DllGetClassObject`/`DllCanUnloadNow`. Asks first, then runs as a cancellable background task; one undo step, so a cancelled removal changes nothing. |

*Identify GUID Here*, *Define GUID Here*, *Name GUID Here...*, *Define Common
Interface Types*, *Define Interface Type...* and *Show GUID Database Summary*
also run in the background after their questions (the first use parses the
bundled databases and interface catalog). While a run, a removal, *Define GUID
Here*, *Name GUID Here...* or one of the two interface type commands is
changing a view, another of them on the same view is refused with a message,
so that their records of what the plugin wrote and their undo steps do not
mix.

**Where results appear.** Runs open a Markdown report (setting `showReport`)
whose addresses are links: a click navigates to the GUID or the call. The
single-step commands show their result in a message box and in the log
(**View > Log**). Every change can be undone with **Edit > Undo**; after the
database has been saved and reopened, use *Remove COM GUID Resolver
Annotations* instead.

GUID text is accepted as `{8-4-4-4-12}`, `8-4-4-4-12` or 32 hex digits, in
any letter case.

## Settings

Group *COM GUID Resolver* (`com_guid.*`):

| Key | Title | Default | Meaning |
|---|---|---|---|
| `alignment` | GUID alignment | 4 | Address alignment of the GUID search: 1, 2, 4, 8 or 16 (a list in the Settings UI). |
| `nameGuids` | Name and type GUIDs | true | Type and name the GUIDs. |
| `commentGuids` | Comment GUIDs | false | Also comment every GUID with its text and all its names. |
| `scanStrings` | Find GUIDs in strings | true | Find GUIDs written as text in strings and comment the strings with known ones. |
| `resolveCalls` | Resolve COM calls | true | Analyse the COM calls in whole-view runs (the per-function command always does). |
| `followInterfaceMethods` | Follow interface methods | true | Also resolve the methods of the interfaces found (`ConnectServer`, `ExecQuery` ...). |
| `resolveWrappers` | Resolve wrapper functions | true | Analyse the callers of functions that forward their parameters to COM calls. |
| `commentCalls` | Comment COM calls | true | Comment the analysed calls. |
| `tagCalls` | Tag COM calls | true | Tag the analysed calls with a `COM call` tag. |
| `typeVariables` | Type interface pointers | true | Type the out-pointer variables. |
| `renameVariables` | Rename interface pointers | true | Rename them after the interface, and name GUID stack variables, `MULTI_QI` arrays and wrapper parameters; off: types only. |
| `fallbackIUnknown` | IUnknown for other interfaces | true | Use `IUnknown*` for interfaces without a type. |
| `nameUnknownGuids` | Name unknown GUID arguments | true | Name GUID arguments that the database does not know. |
| `reportCandidates` | Report unknown GUID-like values | false | List unknown GUID-like values (see below) in the report. |
| `showReport` | Show report | true | Show the Markdown report after a run. |
| `databasePaths` | Extra GUID databases | empty | Extra GUID database files; their names win over the bundled ones. |

With `reportCandidates`, the report also lists values in non-executable
segments that look like GUIDs (RFC 4122 variant bits with version 1 to 5 and
at least six distinct byte values, or the OLE form
`{xxxxxxxx-xxxx-xxxx-C000-000000000046}`), are referenced from somewhere in
the view and are not in the database. This is a heuristic list; nothing is
annotated from it.

## The report

The report lists the database and the settings used, the supported APIs
present in the view (with the number of import slots, thunks or named
functions that stand for one, when there are several), how many functions
and call sites were examined, the changes made (counts that are zero are left out;
an annotation that is already exactly in place is not written again and is
counted only under *annotations already in place*, so a re-run on an
unchanged view reports no changes),
notes (variables that receive conflicting interfaces, wrappers that were
followed, settings that are off), and tables of GUIDs (with what was done for
each: named, existing name kept, skipped inside a function ...), COM calls
(with the type and variable given to each out-pointer), GUIDs in strings and,
optionally, GUID-like values. When no call was found, it says whether call
analysis is switched off (`resolveCalls`), no supported API is imported at
all, or calls exist but none could be read.

## The GUID database

`com_guid/data/guids.json.gz` holds 15,407 GUIDs with 15,957 names (7,776
IIDs, 3,114 CLSIDs, 13 LIBIDs and 5,054 other GUID constants such as
`FOLDERID_*`, `SID_*`, `GUID_DEVINTERFACE_*` and `MF_*`) and 2,308 property
keys, extracted with `tools/gen_guid_db.py` from `Windows.Win32.winmd` of
win32metadata 63.0.31, which Microsoft redistributes under MIT OR Apache-2.0
in the `windows-bindgen` crate. `com_guid/data/supplement.json` adds 34
GUIDs that win32metadata lacks (script and Office automation classes such as
`Scripting.FileSystemObject`, `WScript.Shell` and `Excel.Application`, and
auto-elevating classes and interfaces such as `CMSTPLUA` and `ICMLuaUtil`)
and 50 ProgIDs, checked against the registry. Sources, checksums, what was
left out and how the files were validated are in
`com_guid/data/PROVENANCE.md`. Names are kept as win32metadata publishes them
(some kernel-streaming GUIDs carry a `CLSID_` prefix there although they are
not class IDs).

Extra databases use the same format and may be gzip-compressed:

```json
{"format": "com-guid-database", "version": 1, "source": "my notes",
 "entries": [["DC12A687-737F-11CF-884D-00AA004B2E24", "IID", "IWbemLocator"],
             ["4C96BE40-915C-11CF-99D3-00AA004AE837", "GUID", "SID_STopLevelBrowser"]],
 "propertykeys": [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", 2, "PKEY_Title"]],
 "progids": [["WScript.Shell", "72C24DD5-D70A-438B-8A42-98424B88AFB8"]]}
```

`kind` is `IID`, `CLSID`, `LIBID` or `GUID`; for the first three `name` is a C
identifier without the kind prefix, for `GUID` it is the whole symbol.
`propertykeys` and `progids` are optional. Files are read with size limits
(32 MiB, also after decompression, and 250,000 entries); a file that is
missing or malformed is skipped, and the report and the database summary say
which file and why.

**Your own machine's names.** `tools/registry_db.py` writes the CLSIDs,
interfaces, type libraries and ProgIDs registered under `HKEY_CLASSES_ROOT`
of the Windows machine it runs on into such a file (it only reads the
registry):

```
python tools/registry_db.py my-registry.json.gz
```

Add the file to `databasePaths` to use it.

## Limitations

- GUIDs that a program computes at run time, decrypts or reads from files
  are not found; a stack GUID is found only when the instructions that
  dominate the call write it with constants, copy it from a global or get it
  from `CLSIDFromString`/`CLSIDFromProgID`.
- The analysis does not use SSA: a variable's value is its definition earlier
  in the same basic block or its only definition in the function. Values that
  flow through memory other than stack variables, or through several
  definitions, are not followed.
- Interface methods are recognised only for objects whose interface the
  analysis or the types show. A member filled in one function and used in
  another is followed only through its structure type. Interfaces outside
  win32metadata (`ICMLuaUtil`, for example) are named from the database but
  typed as `IUnknown*`.
- Out-pointers that are fields of a variable (`&this->m_p`) are commented but
  not typed (the structure member is not changed).
- Interface pointers returned as a value are typed for exported functions;
  methods that return an interface pointer as their value are not modelled.
- Wrappers are followed two levels deep, and only when the wrapper passes its
  parameters on unchanged.
- The Binary Ninja glue is tested against an offline fake of the Binary Ninja
  API whose C parser is strict about unknown type names. Where a Binary Ninja
  installation is present, a test parses its Python API sources and checks
  that every function, method and attribute the plugin uses exists with the
  same parameters (checked against Binary Ninja 6.0). The test suite does not
  drive a running Binary Ninja instance.

The plugin makes no network connections and collects no telemetry.

## Prior art

Naming COM GUIDs and typing the interface pointers of COM calls is
established work. This plugin is a modest, independent helper for the same
task, and it builds on what the projects below showed and shared. With thanks
to their authors:

- Binary Ninja itself (Vector 35 Inc.). Version 4.0 added the COM features
  described in
  [Enhancing COM Reverse Engineering in Binary Ninja 4.0](https://binary.ninja/2024/02/12/enhancing-com-reverse-engineering.html):
  the Windows type libraries carry metadata that maps interface GUIDs to their
  types, and class and other GUIDs to their names, a data renderer shows a
  `GUID` with the name of its interface, and *Import Type by GUID* in the
  Types view imports the COM type that belongs to a GUID. All three are
  present in Binary Ninja 6.0. When the view, its platform or its type
  libraries already have a type with the name of an interface, this plugin
  uses that type instead of its bundled one.
- [COMpanion](https://github.com/Vector35/COMpanion) by Vector 35 Inc. (MIT),
  the Binary Ninja plugin introduced in the same article and listed in the
  Official catalog of the Extension Manager. Its *COMpanion - Apply Types*
  command searches the binary's sections for the GUIDs that the platform's
  type library knows, types them as `GUID` and names them, and types and
  renames the out-pointer variable of `CoCreateInstance` and
  `CoGetClassObject` calls with the interface type it imports by GUID. Both
  steps are also part of what this plugin does.
- The COM Helper plugin by Hex-Rays, distributed with IDA (commercial), which
  names a GUID from the registry or IDA's `cfg/clsid.cfg` list and imports the
  matching `<name>Vtbl` type from the loaded type libraries; see
  [Igor's Tip of the Week #93](https://hex-rays.com/blog/igors-tip-of-the-week-93-com-reverse-engineering-and-com-helper).
- [ComIDA](https://github.com/airbus-cert/comida) by Airbus CERT
  (Apache-2.0), an IDA plugin that finds references to the COM class and
  interface GUIDs registered on the machine and, with the Hex-Rays decompiler,
  infers the interface types of `CoCreateInstance`, `CoGetCallContext` and
  `QueryInterface` calls.
- [COM-Code-Helper](https://github.com/fboldewin/COM-Code-Helper) by Frank
  Boldewin (IDAPython scripts; the repository states no license), whose
  `ClassAndInterfaceToNames` names class and interface GUIDs and creates their
  structures, and whose second script creates vtable structures derived from
  the Microsoft SDK.
- [r2com](https://github.com/newlog/r2com) by giomismo and newlog (a radare2
  script; the repository states no license), which comments the instruction
  that pushes the `rclsid` argument of `CoCreateInstance` with the CLSID and
  the description of its COM class from a bundled CLSID list.
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) by the National
  Security Agency (Apache-2.0), which has GUID data types and lists of known
  GUIDs to name them.
- [win32metadata](https://github.com/microsoft/win32metadata) by Microsoft
  (MIT), the source of the GUID names, interface definitions and API
  descriptions this plugin bundles (see *License* below).

This plugin provides:

- a GUID database bundled with it (interface, class, type library, known
  folder, service and other GUIDs and property keys from win32metadata, plus
  ProgIDs and further GUIDs from a small supplement), which you can extend
  with your own files;
- GUIDs written as text in strings, such as elevation monikers and CLSID
  registry paths;
- named GUID arguments and typed interface out-pointers for calls of about
  1,100 Windows API functions, of `QueryInterface` and of the methods of the
  interfaces they hand out, followed along call chains and through globals,
  structure members and wrapper functions, with vtable types for the 7,845
  interfaces of win32metadata;
- a record of the annotations each run wrote (symbols, data variables,
  comment lines, tags, variable names and types), so that re-runs update them
  and *Remove COM GUID Resolver Annotations* removes them.

No code from these projects is used; this implementation follows the public
COM and Windows API documentation of Microsoft, and its data generator reads
the metadata file as the ECMA-335 standard describes. COM GUID Resolver is
not affiliated with or endorsed by Vector 35, Hex-Rays, Airbus, Frank
Boldewin, the authors of r2com, the National Security Agency or Microsoft.

## Development

```
python -m pytest tests/ -v
```

Requires only `pytest` (Python 3.10 to 3.13; the core is standard library
only). `com_guid/core/` holds all logic, does not import `binaryninja` and
reads no files except its own bundled data; `storage.py` reads and writes the
GUID database files you configure; `bn_adapter.py` converts between Binary
Ninja objects and core values; `plugin.py` registers the commands and
settings.

To regenerate the data files (and the win32metadata snapshots the tests use):

```
python tools/gen_guid_db.py Windows.Win32.winmd com_guid/data/guids.json.gz \
    --interfaces com_guid/data/interfaces.json.gz --apis-db com_guid/data/apis.json.gz \
    --vtables tests/data/win32metadata_vtables.json --apis tests/data/win32metadata_apis.json.gz
```

Environment variables for optional tests:

| Variable | Effect |
|---|---|
| `COM_GUID_WINMD` | Path of `Windows.Win32.winmd`: the test suite also regenerates the three data files and both snapshots and compares them with the shipped ones. |
| `COM_GUID_REAL_REGISTRY` | `1`: run `tools/registry_db.py` against this machine's registry (Windows only). |
| `BN_PYTHON_API` | Directory that contains Binary Ninja's `binaryninja/` Python package, for `tests/test_bn_api_conformance.py`; without it the usual installation directories are tried, and the test is skipped when none is found. |

## License

Third-party data: the bundled GUID, interface and API data
(`com_guid/data/guids.json.gz`, `interfaces.json.gz`, `apis.json.gz`) and the
two test snapshots in `tests/data/` were generated from Microsoft's
win32metadata (`Windows.Win32.winmd` as published in the `windows-bindgen`
crate under MIT OR Apache-2.0) and are used under the MIT license, Copyright
(c) Microsoft Corporation. The notice is in
`com_guid/data/LICENSE-win32metadata.txt`; sources, checksums and how the
files were made are in `com_guid/data/PROVENANCE.md` and
`tests/data/PROVENANCE.md`. `com_guid/data/supplement.json` was compiled for
this project and is covered by its license.

MIT, see [LICENSE](LICENSE).
