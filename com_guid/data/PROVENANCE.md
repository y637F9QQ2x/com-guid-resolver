# Provenance of the bundled data

The plugin ships four data files:

| File | Contents | Source |
|---|---|---|
| `guids.json.gz` | GUID names, property keys | win32metadata (generated) |
| `interfaces.json.gz` | COM interfaces with their methods, and the C types they use | win32metadata (generated) |
| `apis.json.gz` | argument roles of exported COM functions | win32metadata (generated) |
| `supplement.json` | curated GUIDs and ProgIDs that win32metadata lacks | written by hand, checked against the registry |

None of them contains code. The generated files hold names, GUID values,
parameter names and C type spellings taken from the metadata, nothing else.

## Source of the generated files

- Project: win32metadata, <https://github.com/microsoft/win32metadata>
- File: `Windows.Win32.winmd`, win32metadata version 63.0.31, SHA-256
  `97d24cf1a9dc3e50782bbf1dba0952bf6a025fa583d8b3ae6c5ef713b463c869`
- Obtained from: the `windows-bindgen` 0.66.0 crate published by Microsoft
  on crates.io (<https://crates.io/crates/windows-bindgen>, repository
  <https://github.com/microsoft/windows-rs>), member
  `default/Windows.Win32.winmd`. Crate file SHA-256
  `81b7ec123a4eadd44d1f44f76804316b477b2537abed9a2ab950b3c54afa1fcf`
  (identical to the checksum published by the crates.io registry).
- License: the crate's `default/readme.md` states that the `.winmd` files in
  that folder "are licensed via MIT or Apache-2.0", and names
  `Microsoft.Windows.SDK.Win32Metadata` 63.0.31 as their source. This project
  uses the data under the MIT license; the notice is in
  `LICENSE-win32metadata.txt` next to this file.
- Note: the NuGet package `Microsoft.Windows.SDK.Win32Metadata` itself ships
  with the Windows SDK license terms (`sdk_license.txt`). The bundled data
  was not taken from the NuGet package but from the MIT/Apache-2.0 copy in
  the windows-bindgen crate.
- The license statement of the crate's `default/readme.md`, the crate's
  `MIT OR Apache-2.0` license on crates.io and the crate checksum above were
  checked again on 2026-12-12.
- The win32metadata repository's own LICENSE adds that the repository "does
  not change the licenses of the original SDK headers used to generate the
  metadata". The bundled files contain no header text, comments or code:
  only identifiers and values (GUIDs, names, parameter names, type spellings
  and layouts) read from the `.winmd` file that Microsoft licenses under MIT
  or Apache-2.0 as quoted above.

## How they were produced

Generated on 2026-11-29 with Python 3.14.6 (`apis.json.gz` and the API
snapshot regenerated on 2026-11-30 from the same file, after the generator
started recording plain GUID parameters and interface return values; the
other files were regenerated too and came out identical):

```
python tools/gen_guid_db.py Windows.Win32.winmd com_guid/data/guids.json.gz \
    --source "win32metadata 63.0.31: Windows.Win32.winmd from the windows-bindgen 0.66.0 crate (MIT OR Apache-2.0, Copyright (c) Microsoft Corporation)" \
    --interfaces com_guid/data/interfaces.json.gz --apis-db com_guid/data/apis.json.gz \
    --vtables tests/data/win32metadata_vtables.json --apis tests/data/win32metadata_apis.json.gz
```

The tool reads the ECMA-335 metadata tables itself (no .NET runtime).
Running it twice on the same input produced byte-identical files.

### `guids.json.gz`

The values of every `Windows.Win32.Foundation.Metadata.GuidAttribute`:

| Attribute target | Count | Stored as |
|---|---|---|
| interface type definitions | 7776 | `IID`, the interface name |
| member-less class definitions (coclasses) | 2500 | `CLSID`, the class name |
| `System.Guid` constants named `CLSID_*` | 615 | `CLSID`, name without the prefix |
| `System.Guid` constants named `DIID_*` | 5 | `IID`, name without the prefix |
| `System.Guid` constants named `LIBID_*` | 13 | `LIBID`, name without the prefix |
| other `System.Guid` constants (`FOLDERID_*`, `SID_*`, `GUID_*`, `MF_*` ...) | 5064 | `GUID`, the full constant name |

Left out: 4 structures that carry a GUID attribute, and the all-zero GUID
(11 constants such as `CLSID_GUID_NULL` and `GUID_PARTITION_ENTRY_UNUSED_GUID`).

Result: 15407 distinct GUIDs with 15957 names (7776 `IID`, 3114 `CLSID`,
13 `LIBID`, 5054 `GUID`). 433 GUIDs have more than one name (for example
`{56A868B1-0AD4-11CE-B03A-0020AF0BA770}` is both `IID_IMediaControl` and
`LIBID_QuartzNetTypeLib`). The names of one GUID are ordered IID, CLSID,
LIBID, GUID, then type definitions before constants, then alphabetically;
the first is the primary name.

Property keys: the 2544 `PROPERTYKEY`/`DEVPROPKEY` constants (`PKEY_*`,
`DEVPKEY_*`, `WPD_*` ...), whose `ConstantAttribute` holds the format ID and
the property ID, give 2308 distinct (format ID, property ID) pairs over 602
format IDs; where two constants share a pair the alphabetically first name
is kept. 2 constants with a null format ID are left out.

Names are kept exactly as win32metadata publishes them. Some kernel-streaming
and media GUIDs carry a `CLSID_` prefix there although they are not COM class
IDs (for example `CLSID_KSDATAFORMAT_SUBTYPE_PCM`); they are stored with kind
`CLSID` and name `KSDATAFORMAT_SUBTYPE_PCM`.

Validation done when the file was first generated: 21 GUIDs with their names
from the Windows SDK headers (IUnknown, IDispatch, IClassFactory, the WMI,
Task Scheduler, BITS and shell interfaces and classes) are present (the test
suite checks them again), and on the generating machine (Windows 11, build
10.0.26300) 3297 of the database IIDs are registered under
`HKEY_CLASSES_ROOT\Interface`; for 3245 of them the registry name equals a
database name, the other 52 registry names are descriptive texts such as
`IAzScope interface` or `AVIFile Interface 1.22`.

### `interfaces.json.gz`

All 7845 interface type definitions (69 of them without an IID, such as
`ID3D12ShaderReflectionType`, which are not COM-refcounted) with their base
interface, their IID and their own 45794 methods: parameter names, C type
spellings and the `[Out]`, `[ComOutPtr]` and `[Const]` flags. A `const GUID*`
parameter is spelled `REFIID`, `REFCLSID` or `REFGUID` after its name.
Names that are C keywords get a trailing `_`; duplicate method names within
one interface (C++ overloads) get a number. Four interface names exist in two
namespaces (`IImageList`, `IComponent`, `IResourceManager`,
`IRangeException`); the second one gets the last namespace part as suffix
(`IImageList_Mmc`) and is found through its IID.

Plus the 4539 named types those signatures reach, directly or through struct
members: 2313 typedefs (enums with their underlying type, native typedefs
such as `HRESULT` or `PWSTR`, function pointers as `void*`), 2033 structs
and 193 unions with their members, array sizes and packing. Nested
anonymous types are named after their parent (`VARIANT__Anonymous_e__Union`).
Types that exist in several architecture variants use the x64 variant. 11
references to types outside the file (WinRT) are spelled `void*`.

The test suite renders every interface as C and parses it with a strict C
parser, with and without the Windows platform types.

### `apis.json.gz`

The argument roles of the 1106 exported functions that take a GUID or hand
out an interface pointer, with their DLL:

- 630 take a CLSID, IID or LIBID (`const GUID*` parameters named `*clsid*`,
  `*iid*`, `*libid*`, or `guid` in a type-library function), hand out an
  interface pointer through a parameter (a `void**` `[ComOutPtr]` parameter,
  a `void**` after an IID parameter, or an `IFoo**` `[Out]` parameter) or
  take a `MULTI_QI*` array;
- 11 return an interface pointer as their value (`IFoo*` return type, e.g.
  `SHCreateMemStream` and `SHOpenRegStreamW` return `IStream*`), recorded as
  `returns`;
- 465 take only service IDs (`*service*`) or other GUIDs (any further
  `const GUID*` or non-`[Out]` `GUID*` parameter, such as the `FOLDERID_*` of
  `SHGetKnownFolderPath`).

The 30 hand-written specs in `core/comcalls.py` replace 24 of them and add 6
that the metadata cannot express (`CLSIDFromString`, `CLSIDFromProgID(Ex)`
and `IIDFromString`, which take or produce GUID text, `DllGetClassObject`,
which COM servers export, and `IUnknown::QueryInterface`). The test snapshot
`tests/data/win32metadata_apis.json.gz` records each function's parameter names
and sizes and the size of its return value.

## `supplement.json`

Curated entries for GUIDs that COM-abusing code uses but win32metadata does
not name: script and automation classes (`Scripting.FileSystemObject`,
`WScript.Shell`, `MSScriptControl.ScriptControl`, the ADO classes ...),
auto-elevating classes and interfaces (`CMSTPLUA`, `ICMLuaUtil`,
`ColorDataProxy`, `IElevatedFactoryServer` ...), `MMC20.Application`
(win32metadata names it only `CLSID_Application`) and the four Office
applications. 35 names for 35 GUIDs (34 of them not in win32metadata) and
50 ProgIDs.

Every CLSID, IID and ProgID except the Office ones was read from
`HKEY_CLASSES_ROOT` (`CLSID\{...}`, `Interface\{...}`, `<ProgID>\CLSID`) of
Windows 11 build 10.0.26300; class names follow the registry's own name or
ProgID. The Office application CLSIDs (`Excel.Application`
`{00024500-0000-0000-C000-000000000046}`, `Word.Application`
`{000209FF-0000-0000-C000-000000000046}`, `Outlook.Application`
`{0006F03A-0000-0000-C000-000000000046}`, `PowerPoint.Application`
`{91493441-5A91-11CF-8700-00AA0060263B}`) are those of the Office object
model documentation; Office was not installed on that machine. Its names win
over win32metadata's when a GUID is in both.

The file was compiled for this project as described above and is distributed
with the plugin under the plugin's MIT license.

## Checksums of the shipped files

- `guids.json.gz`: 467842 bytes, SHA-256
  `aabdbdf24bcdbd52f15098f86ea7653e7ce5e234373f23e6170e4b7eccf81cd1`
- decompressed JSON document: 1343169 bytes, SHA-256
  `351c70df24831ebd164067233a82c1c66b127daf069783febf607148a1a207c9`
- `interfaces.json.gz`: 847002 bytes; decompressed JSON document: 4965810 bytes, SHA-256
  `a377aed0345d88bc0cd3ae88a8da67cb2aabcc52292c6905bd65d1d0e52ca3a4`
- `apis.json.gz`: 12582 bytes; decompressed JSON document: 89173 bytes, SHA-256
  `600e5a57335beea2eed3ad5e940c3dd80135ecfaa00aead62e8c0ba1c089c931`

The JSON documents are deterministic for the same input file (sorted, compact
separators, ASCII only). The gzip bytes can differ between zlib builds, so
compare the decompressed documents when reproducing the files.

## Format

```
{"format": "com-guid-database", "version": 1, "source": "...",
 "entries": [["00000000-0000-0000-C000-000000000046", "IID", "IUnknown"], ...],
 "propertykeys": [["F29F85E0-4FF9-1068-AB91-08002B27B3D9", 2, "PKEY_Title"], ...],
 "progids": [["WScript.Shell", "72C24DD5-D70A-438B-8A42-98424B88AFB8"], ...]}
```

Extra databases configured in the plugin settings use the same format (plain
or gzip-compressed); `propertykeys` and `progids` are optional.

## Test fixtures

The two snapshots in `tests/data/` were generated from the same
`Windows.Win32.winmd` by the command above; see `tests/data/PROVENANCE.md`.
