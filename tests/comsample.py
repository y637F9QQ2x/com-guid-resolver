"""Builders for fake MLIL expressions and a small synthetic COM client view (test helper)."""

from __future__ import annotations

import binaryninja as bn
from binaryninja import MediumLevelILInstruction as Instr
from binaryninja import MediumLevelILOperation as Op
from binaryninja import RegisterValue
from binaryninja import RegisterValueType as Value

from com_guid.core.guid import GUID

# --------------------------------------------------------------------------- MLIL expression builders


def const(value):
    return Instr(Op.MLIL_CONST, constant=value, value=RegisterValue(Value.ConstantValue, value))


def const_ptr(value):
    return Instr(Op.MLIL_CONST_PTR, constant=value, value=RegisterValue(Value.ConstantPointerValue, value))


def imported(value):
    return Instr(Op.MLIL_IMPORT, constant=value, value=RegisterValue(Value.ImportedAddressValue, value))


def extern_ptr(value):
    return Instr(Op.MLIL_EXTERN_PTR, constant=value, offset=0, value=RegisterValue(Value.ExternalPointerValue, value))


def address_of(variable):
    return Instr(Op.MLIL_ADDRESS_OF, src=variable)


def address_of_field(variable, offset):
    return Instr(Op.MLIL_ADDRESS_OF_FIELD, src=variable, offset=offset)


def var(variable, value=None):
    return Instr(Op.MLIL_VAR, src=variable, value=value)


def load(src):
    return Instr(Op.MLIL_LOAD, src=src)


def load_struct(src, offset):
    return Instr(Op.MLIL_LOAD_STRUCT, src=src, offset=offset)


def add(left, right):
    return Instr(Op.MLIL_ADD, left=left, right=right)


def call(address, dest, params, operation=Op.MLIL_CALL, output=()):
    return Instr(operation, address=address, dest=dest, params=list(params), output=list(output))


def nop(address):
    return Instr(Op.MLIL_NOP, address=address)


def set_var(address, variable, src, size=8):
    return Instr(Op.MLIL_SET_VAR, address=address, dest=variable, src=src, size=size)


def set_var_field(address, variable, offset, src, size=8):
    return Instr(Op.MLIL_SET_VAR_FIELD, address=address, dest=variable, offset=offset, src=src, size=size)


def store(address, dest, src, size=8):
    return Instr(Op.MLIL_STORE, address=address, dest=dest, src=src, size=size)


def cmp_e(left, right):
    return Instr(Op.MLIL_CMP_E, left=left, right=right)


def if_(address, condition):
    return Instr(Op.MLIL_IF, address=address, condition=condition)


# --------------------------------------------------------------------------- well-known GUIDs (Windows SDK)

IID_IUNKNOWN = GUID.from_string("{00000000-0000-0000-C000-000000000046}")
IID_IDISPATCH = GUID.from_string("{00020400-0000-0000-C000-000000000046}")
IID_ICLASSFACTORY = GUID.from_string("{00000001-0000-0000-C000-000000000046}")
CLSID_WBEMLOCATOR = GUID.from_string("{4590F811-1D3A-11D0-891F-00AA004B2E24}")
IID_IWBEMLOCATOR = GUID.from_string("{DC12A687-737F-11CF-884D-00AA004B2E24}")
IID_IWBEMSERVICES = GUID.from_string("{9556DC99-828C-11CF-A37E-00AA003240C7}")
IID_IWBEMCLASSOBJECT = GUID.from_string("{DC12A681-737F-11CF-884D-00AA004B2E24}")
IID_IENUMWBEMCLASSOBJECT = GUID.from_string("{027947E1-D731-11CE-A357-000000000001}")
CLSID_TASKSCHEDULER = GUID.from_string("{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}")
IID_ITASKSERVICE = GUID.from_string("{2FABA4C7-4DA9-4013-9697-20CC3FD40F85}")
CLSID_BACKGROUNDCOPYMANAGER = GUID.from_string("{4991D34B-80A1-4291-83B6-3328366B9097}")
IID_IBACKGROUNDCOPYMANAGER = GUID.from_string("{5CE34C0D-0DC9-4C1F-897C-DAA1B78CEE7C}")
CLSID_SHELLLINK = GUID.from_string("{00021401-0000-0000-C000-000000000046}")
IID_IMEDIACONTROL = GUID.from_string("{56A868B1-0AD4-11CE-B03A-0020AF0BA770}")  # also LIBID_QuartzNetTypeLib
UNKNOWN_CLSID = GUID.from_string("{12345678-9ABC-4DEF-8123-456789ABCDEF}")
UNKNOWN_IID = GUID.from_string("{FEDCBA98-7654-4321-8FED-CBA987654321}")

# --------------------------------------------------------------------------- a synthetic x64 COM client

BASE = 0x140000000
TEXT = BASE + 0x1000
RDATA = BASE + 0x3000
IDATA = BASE + 0x5000
DATA = BASE + 0x6000
SIZE = 0x7000

RDATA_LAYOUT = (  # (offset in .rdata, GUID); 4-byte aligned like MSVC output
    (0x000, CLSID_WBEMLOCATOR),
    (0x010, IID_IWBEMLOCATOR),
    (0x020, IID_IWBEMSERVICES),
    (0x034, CLSID_TASKSCHEDULER),   # 4-aligned but not 16-aligned
    (0x044, IID_ITASKSERVICE),
    (0x060, UNKNOWN_CLSID),
    (0x070, UNKNOWN_IID),
    (0x080, IID_IUNKNOWN),
    (0x0A0, IID_IMEDIACONTROL),
)
IAT_COCREATEINSTANCE = IDATA + 0x10
IAT_LOADREGTYPELIB = IDATA + 0x18
IAT_COGETCLASSOBJECT = IDATA + 0x20
GLOBAL_LOCATOR = DATA + 0x40


def guid_address(guid):
    return next(RDATA + offset for offset, g in RDATA_LAYOUT if g == guid)


def build_view(*, windows=True, arch="x86_64", library_types=()):
    """A view with GUIDs in .rdata, CoCreateInstance/LoadRegTypeLib imports and three functions.

    ``main``     CoCreateInstance(&CLSID_WbemLocator, 0, 1, &IID_IWbemLocator, &var_18)
                 (*(*var_18))(var_18, &IID_IWbemServices, &var_20)        ; QueryInterface
                 CoCreateInstance(&CLSID_Unknown, 0, 1, &IID_Unknown, &var_28)
    ``tasks``    CoCreateInstance(&CLSID_TaskScheduler, 0, 1, &IID_ITaskService, &g_locator)  ; global out-pointer
                 LoadRegTypeLib(&LIBID_QuartzNetTypeLib, 1, 0, 0, &var_8)
    ``dynamic``  CoCreateInstance(rcx, 0, 1, rdx, rax)                    ; nothing constant
    """
    data = bytearray(SIZE)
    for offset, guid in RDATA_LAYOUT:
        start = RDATA - BASE + offset
        data[start:start + 16] = guid.to_bytes()
    segments = [
        bn.Segment(BASE, TEXT, bn.SegmentFlag.SegmentReadable),
        bn.Segment(TEXT, RDATA, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable),
        bn.Segment(RDATA, IDATA, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentContainsData),
        bn.Segment(IDATA, DATA, bn.SegmentFlag.SegmentReadable),
        bn.Segment(DATA, BASE + SIZE, bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable),
    ]
    bv = bn.BinaryView(bytes(data), start=BASE, arch=arch, segments=segments, windows=windows,
                       library_types=library_types, filename="C:\\samples\\client.exe")
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, IAT_COCREATEINSTANCE, "CoCreateInstance")
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, IAT_LOADREGTYPELIB, "LoadRegTypeLib")
    bv.add_auto_symbol(bn.SymbolType.ImportAddressSymbol, IAT_COGETCLASSOBJECT, "__imp_CoGetClassObject")

    main = bv.add_function(TEXT, TEXT + 0x100, name="main")
    var_18 = main.add_var("var_18")
    var_20 = main.add_var("var_20")
    var_28 = main.add_var("var_28")
    main.set_instructions([
        nop(TEXT),
        call(TEXT + 0x10, imported(IAT_COCREATEINSTANCE),
             [const_ptr(guid_address(CLSID_WBEMLOCATOR)), const(0), const(1),
              const_ptr(guid_address(IID_IWBEMLOCATOR)), address_of(var_18)]),
        call(TEXT + 0x20, load(load(var(var_18))),
             [var(var_18), const_ptr(guid_address(IID_IWBEMSERVICES)), address_of(var_20)]),
        call(TEXT + 0x30, imported(IAT_COCREATEINSTANCE),
             [const_ptr(guid_address(UNKNOWN_CLSID)), const(0), const(1),
              const_ptr(guid_address(UNKNOWN_IID)), address_of(var_28)]),
    ])
    tasks = bv.add_function(TEXT + 0x100, TEXT + 0x200, name="tasks")
    var_8 = tasks.add_var("var_8")
    tasks.set_instructions([
        call(TEXT + 0x110, imported(IAT_COCREATEINSTANCE),
             [const_ptr(guid_address(CLSID_TASKSCHEDULER)), const(0), const(1),
              const_ptr(guid_address(IID_ITASKSERVICE)), const_ptr(GLOBAL_LOCATOR)]),
        call(TEXT + 0x120, imported(IAT_LOADREGTYPELIB),
             [const_ptr(guid_address(IID_IMEDIACONTROL)), const(1), const(0), const(0), address_of(var_8)]),
    ])
    dynamic = bv.add_function(TEXT + 0x200, TEXT + 0x300, name="dynamic")
    rcx = dynamic.add_var("rcx")
    dynamic.set_instructions([
        call(TEXT + 0x210, imported(IAT_COCREATEINSTANCE),
             [var(rcx), const(0), const(1), var(rcx), var(rcx)]),
    ])
    for function, address in ((main, TEXT + 0x10), (main, TEXT + 0x30), (tasks, TEXT + 0x110),
                              (dynamic, TEXT + 0x210)):
        bv.add_code_ref(IAT_COCREATEINSTANCE, function, address)
    bv.add_code_ref(IAT_LOADREGTYPELIB, tasks, TEXT + 0x120)
    bv.add_code_ref(guid_address(IID_IWBEMSERVICES), main, TEXT + 0x20)
    return bv
