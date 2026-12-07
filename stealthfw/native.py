"""Low level Windows primitives for the stealth layer.

Three capabilities live here and nowhere else:

* PEB access - process parameters (image path, command line, current
  directory, environment block) and the loader module lists.
* Export resolution without relying on a possibly hooked ``GetProcAddress``
  call site, plus a private ``syscall`` stub generator so GUI system calls
  (``NtUserPostMessage`` and friends) can be issued without going through the
  user-mode stubs another process may have patched.
* Minimal PE parsing of the on-disk DLL so a syscall id can still be read when
  the in-memory stub is hooked.

Every function is written defensively: they raise on failure and the callers
in the rest of the package wrap them.  Nothing here is required for the app to
work, so a failure degrades instead of crashing.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import struct
import sys

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    nt = ctypes.WinDLL("ntdll", use_last_error=True)
else:  # pragma: no cover - the framework is Windows only
    _k32 = None
    nt = None

_ULONG_PTR = ctypes.c_size_t
_HANDLE = ctypes.c_void_p


# --------------------------------------------------------------------------
# module / export resolution
# --------------------------------------------------------------------------
def _bind_export_helpers():
    if not IS_WINDOWS:
        return
    _k32.GetModuleHandleW.restype = ctypes.c_void_p
    _k32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    _k32.GetProcAddress.restype = ctypes.c_void_p
    _k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]


_bind_export_helpers()

_export_cache: dict[tuple[str, str], int] = {}


def module_base(name: str) -> int:
    """Base address of an already loaded module (0 when absent)."""
    if not IS_WINDOWS:
        return 0
    return int(_k32.GetModuleHandleW(name) or 0)


def export_address(module: str, func: str) -> int:
    key = (module.lower(), func)
    cached = _export_cache.get(key)
    if cached is not None:
        return cached
    base = module_base(module)
    if not base:
        return 0
    addr = int(_k32.GetProcAddress(ctypes.c_void_p(base), func.encode()) or 0)
    if addr:
        _export_cache[key] = addr
    return addr


def read_bytes(address: int, size: int) -> bytes:
    return ctypes.string_at(ctypes.c_void_p(address), size)


def read_ptr(address: int) -> int:
    return struct.unpack("<Q" if ctypes.sizeof(ctypes.c_void_p) == 8 else "<I",
                         read_bytes(address, ctypes.sizeof(ctypes.c_void_p)))[0]


def write_ptr(address: int, value: int) -> None:
    ctypes.memmove(ctypes.c_void_p(address), ctypes.byref(_ULONG_PTR(value)),
                   ctypes.sizeof(_ULONG_PTR))


# --------------------------------------------------------------------------
# PE parsing - read a syscall id from the file when memory looks hooked
# --------------------------------------------------------------------------
_pe_cache: dict[str, bytes] = {}


def _pe_sections(data: bytes):
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE image")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff + 2)[0]
    size_optional = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        export_rva = struct.unpack_from("<I", data, opt + 112)[0]
    elif magic == 0x10B:
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
        export_rva = struct.unpack_from("<I", data, opt + 96)[0]
    else:
        raise ValueError("unknown optional header magic")
    sections = []
    section = opt + size_optional
    for index in range(num_sections):
        base = section + index * 40
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", data, base + 8)
        sections.append((virtual_address, max(virtual_size, raw_size), raw_pointer))
    return image_base, export_rva, sections


def _rva_to_offset(rva: int, sections) -> int:
    for virtual_address, size, raw_pointer in sections:
        if virtual_address <= rva < virtual_address + size:
            return raw_pointer + (rva - virtual_address)
    return rva


def file_prologue(module_path: str, func: str, size: int = 12) -> bytes:
    """Read the first bytes of an export straight from the DLL on disk."""
    data = _pe_cache.get(module_path)
    if data is None:
        with open(module_path, "rb") as handle:
            data = handle.read()
        _pe_cache[module_path] = data
    _, export_rva, sections = _pe_sections(data)
    if not export_rva:
        return b""
    export_off = _rva_to_offset(export_rva, sections)
    ordinal_base = struct.unpack_from("<I", data, export_off + 16)[0]
    functions = struct.unpack_from("<I", data, export_off + 28)[0]
    names = struct.unpack_from("<I", data, export_off + 32)[0]
    ordinals = struct.unpack_from("<I", data, export_off + 36)[0]
    name_count = struct.unpack_from("<I", data, export_off + 24)[0]
    for index in range(name_count):
        name_rva = struct.unpack_from("<I", data, _rva_to_offset(names, sections) + index * 4)[0]
        name_off = _rva_to_offset(name_rva, sections)
        end = data.find(b"\0", name_off)
        if data[name_off:end].decode("ascii", "ignore") != func:
            continue
        ordinal = struct.unpack_from("<H", data, _rva_to_offset(ordinals, sections) + index * 2)[0]
        function_rva = struct.unpack_from(
            "<I", data, _rva_to_offset(functions, sections) + ordinal * 4)[0]
        offset = _rva_to_offset(function_rva, sections)
        return data[offset:offset + size]
    return b""


# --------------------------------------------------------------------------
# syscall stubs
# --------------------------------------------------------------------------
_MOV_R10_RCX = b"\x4c\x8b\xd1"
_MOV_EAX_IMM = b"\xb8"


def syscall_id_from_prologue(prologue: bytes) -> int:
    """``mov r10, rcx; mov eax, imm32`` -> imm32 (0 when not that shape)."""
    if len(prologue) >= 8 and prologue[:3] == _MOV_R10_RCX and prologue[3:4] == _MOV_EAX_IMM:
        return struct.unpack_from("<I", prologue, 4)[0]
    return 0


def looks_hooked(prologue: bytes) -> bool:
    if not prologue:
        return False
    if syscall_id_from_prologue(prologue):
        return False
    # jmp rel32 / jmp rel8 / int3 / hotpatch mov edi,edi + jmp
    if prologue[0] in (0xE9, 0xEB, 0xCC, 0xC3):
        return True
    return not syscall_id_from_prologue(prologue)


_stub_pages: dict[int, int] = {}


def syscall_stub(syscall_id: int) -> int:
    """Map ``syscall_id`` onto a private ``mov r10,rcx; mov eax,id; syscall; ret``."""
    if not IS_WINDOWS:
        return 0
    cached = _stub_pages.get(syscall_id)
    if cached:
        return cached
    _k32.VirtualAlloc.restype = ctypes.c_void_p
    page = _k32.VirtualAlloc(None, 0x1000, 0x3000, 0x40)  # MEM_COMMIT|MEM_RESERVE, RWX
    if not page:
        raise OSError(ctypes.get_last_error(), "VirtualAlloc failed")
    code = _MOV_R10_RCX + _MOV_EAX_IMM + struct.pack("<I", syscall_id) + b"\x0f\x05\xc3"
    ctypes.memmove(ctypes.c_void_p(page), code, len(code))
    _stub_pages[syscall_id] = int(page)
    return int(page)


_syscall_ids: dict[tuple[str, str], int] = {}


def syscall_id(module: str, func: str) -> int:
    """Resolve the syscall id for ``module!func``, resisting memory hooks."""
    key = (module.lower(), func)
    if key in _syscall_ids:
        return _syscall_ids[key]
    ident = 0
    address = export_address(module, func)
    if address:
        ident = syscall_id_from_prologue(read_bytes(address, 8))
    if not ident:
        base = module_base(module)
        if base:
            ident = _ssn_via_loaded(module, func)
    if not ident:
        path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", module)
        try:
            ident = syscall_id_from_prologue(file_prologue(path, func, 8))
        except OSError:
            ident = 0
    if ident:
        _syscall_ids[key] = ident
    return ident


def _ssn_via_loaded(module: str, func: str) -> int:
    """Fallback: another export of the same DLL may still be unhooked."""
    for candidate in ("NtUserCallOneParam", "NtQueryInformationProcess", "NtUserGetForegroundWindow"):
        if candidate == func:
            continue
        address = export_address(module, candidate)
        if address:
            ident = syscall_id_from_prologue(read_bytes(address, 8))
            if ident:
                # Cannot be reused directly; only proves the page is readable.
                return 0
    return 0


def _bind(func_address: int, restype, argtypes):
    proto = ctypes.WINFUNCTYPE(restype, *argtypes)
    return proto(func_address)


_gui_cache: dict[tuple[str, str], object] = {}


def gui_call(name: str, restype=ctypes.c_int, argtypes=None):
    """Return a callable for ``win32u!name`` that bypasses user-mode hooks."""
    argtypes = argtypes or ()
    key = (name, repr(argtypes))
    existing = _gui_cache.get(key)
    if existing is not None:
        return existing
    ident = syscall_id("win32u.dll", name)
    address = 0
    if ident:
        try:
            address = syscall_stub(ident)
        except OSError:
            address = 0
    if not address:
        address = export_address("win32u.dll", name)
    if not address:
        raise AttributeError(f"win32u.dll!{name} is unavailable")
    bound = _bind(address, restype, argtypes)
    _gui_cache[key] = bound
    return bound


# --------------------------------------------------------------------------
# PEB structures
# --------------------------------------------------------------------------
class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wt.USHORT), ("MaximumLength", wt.USHORT),
                ("Buffer", ctypes.c_void_p)]


class CURDIR(ctypes.Structure):
    _fields_ = [("DosPath", UNICODE_STRING), ("Handle", ctypes.c_void_p)]


class RTL_USER_PROCESS_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("MaximumLength", wt.ULONG), ("Length", wt.ULONG),
        ("Flags", wt.ULONG), ("DebugFlags", wt.ULONG),
        ("ConsoleHandle", ctypes.c_void_p), ("ConsoleFlags", wt.ULONG),
        ("_pad0", wt.ULONG),
        ("StandardInput", ctypes.c_void_p), ("StandardOutput", ctypes.c_void_p),
        ("StandardError", ctypes.c_void_p),
        ("CurrentDirectory", CURDIR),
        ("DllPath", UNICODE_STRING), ("ImagePathName", UNICODE_STRING),
        ("CommandLine", UNICODE_STRING), ("Environment", ctypes.c_void_p),
    ]


class PEB(ctypes.Structure):
    _fields_ = [
        ("InheritedAddressSpace", ctypes.c_ubyte),
        ("ReadImageFileExecOptions", ctypes.c_ubyte),
        ("BeingDebugged", ctypes.c_ubyte),
        ("BitField", ctypes.c_ubyte),
        ("Mutant", ctypes.c_void_p),
        ("ImageBaseAddress", ctypes.c_void_p),
        ("Loader", ctypes.c_void_p),
        ("ProcessParameters", ctypes.c_void_p),
    ]


class LIST_ENTRY(ctypes.Structure):
    _fields_ = [("Flink", ctypes.c_void_p), ("Blink", ctypes.c_void_p)]


class PEB_LDR_DATA(ctypes.Structure):
    _fields_ = [
        ("Length", wt.ULONG), ("Initialized", ctypes.c_ubyte),
        ("_pad", ctypes.c_ubyte * 3), ("SsHandle", ctypes.c_void_p),
        ("InLoadOrderModuleList", LIST_ENTRY),
        ("InMemoryOrderModuleList", LIST_ENTRY),
        ("InInitializationOrderModuleList", LIST_ENTRY),
    ]


class LDR_DATA_TABLE_ENTRY(ctypes.Structure):
    _fields_ = [
        ("InLoadOrderLinks", LIST_ENTRY),
        ("InMemoryOrderLinks", LIST_ENTRY),
        ("InInitializationOrderLinks", LIST_ENTRY),
        ("DllBase", ctypes.c_void_p), ("EntryPoint", ctypes.c_void_p),
        ("SizeOfImage", wt.ULONG), ("_pad", wt.ULONG),
        ("FullDllName", UNICODE_STRING), ("BaseDllName", UNICODE_STRING),
    ]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_long), ("PebBaseAddress", ctypes.c_void_p),
        ("AffinityMask", ctypes.c_void_p), ("BasePriority", ctypes.c_long),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


def _bind_nt():
    nt.NtQueryInformationProcess.restype = ctypes.c_long
    nt.NtQueryInformationProcess.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                             ctypes.c_void_p, ctypes.c_ulong,
                                             ctypes.c_void_p]


_bind_nt()

_peb_cache: dict[str, int] = {}


def peb_address() -> int:
    cached = _peb_cache.get("peb")
    if cached:
        return cached
    info = PROCESS_BASIC_INFORMATION()
    status = nt.NtQueryInformationProcess(ctypes.c_void_p(-1), 0,
                                          ctypes.byref(info), ctypes.sizeof(info), None)
    if status != 0 or not info.PebBaseAddress:
        raise OSError(f"NtQueryInformationProcess failed: {status:#x}")
    _peb_cache["peb"] = int(info.PebBaseAddress)
    return int(info.PebBaseAddress)


def peb_struct() -> PEB:
    return PEB.from_address(peb_address())


def process_parameters() -> RTL_USER_PROCESS_PARAMETERS:
    params = peb_struct().ProcessParameters
    if not params:
        raise OSError("ProcessParameters is null")
    return RTL_USER_PROCESS_PARAMETERS.from_address(int(params))


def _read_unicode(value: UNICODE_STRING) -> str:
    if not value.Buffer or not value.Length:
        return ""
    return ctypes.wstring_at(ctypes.c_void_p(value.Buffer), value.Length // 2)


def _write_unicode(value: UNICODE_STRING, text: str) -> bool:
    """Overwrite a UNICODE_STRING buffer in place, never growing it."""
    if not value.Buffer or not value.MaximumLength:
        return False
    capacity = value.MaximumLength // 2
    payload = text[:max(capacity - 1, 0)]
    encoded = payload.encode("utf-16-le", "ignore") + b"\x00\x00"
    if len(encoded) > value.MaximumLength:
        encoded = encoded[:value.MaximumLength & ~1]
    if len(encoded) < 2:
        return False
    ctypes.memmove(ctypes.c_void_p(value.Buffer), encoded, len(encoded))
    value.Length = len(encoded) - 2
    return True


def command_line() -> str:
    return _read_unicode(process_parameters().CommandLine)


def set_command_line(text: str) -> bool:
    return _write_unicode(process_parameters().CommandLine, text)


def image_path_name() -> str:
    return _read_unicode(process_parameters().ImagePathName)


def set_image_path_name(text: str) -> bool:
    return _write_unicode(process_parameters().ImagePathName, text)


def current_directory() -> str:
    return _read_unicode(process_parameters().CurrentDirectory.DosPath)


def set_current_directory(path: str) -> bool:
    return _write_unicode(process_parameters().CurrentDirectory.DosPath, path)


# --------------------------------------------------------------------------
# environment block
# --------------------------------------------------------------------------
def _environment_address() -> int:
    address = int(process_parameters().Environment or 0)
    if not address:
        raise OSError("Environment block is null")
    return address


def _safe_read(address: int, limit: int = 0x20000, chunk: int = 0x100) -> bytes:
    """Read up to ``limit`` bytes, stopping at the first unmapped page.

    ``ctypes.string_at`` raises ``OSError`` on an access violation, so a block
    that sits near the end of a committed region is read partially instead of
    taking the whole process down.
    """
    collected = bytearray()
    offset = 0
    while offset < limit:
        try:
            part = ctypes.string_at(ctypes.c_void_p(address + offset), chunk)
        except OSError:
            break
        collected += part
        offset += chunk
        if collected.endswith(b"\x00\x00\x00\x00"):
            break
    return bytes(collected)


def environment_entries() -> list[tuple[int, str, str]]:
    """``[(byte_offset, name, value)]`` for the process environment block."""
    base = _environment_address()
    raw = _safe_read(base)
    total = len(raw) // 2
    entries = []
    cursor = 0
    while cursor < total:
        end = cursor
        while end < total and raw[end * 2:end * 2 + 2] != b"\x00\x00":
            end += 1
        if end == cursor:
            break  # empty variable -> end of the block
        chunk = raw[cursor * 2:end * 2].decode("utf-16-le", "ignore")
        name, separator, value = chunk.partition("=")
        if separator:
            entries.append((cursor * 2, name, value))
        cursor = end + 1
    return entries


def environment_value(name: str):
    target = name.upper()
    for _offset, key, value in environment_entries():
        if key.upper() == target:
            return value
    return None


def overwrite_environment_value(name: str, value: str) -> bool:
    """Rewrite an existing variable in place, padding shorter values with spaces."""
    target = name.upper()
    write_base = _environment_address()
    for offset, key, old_value in environment_entries():
        if key.upper() != target:
            continue
        slot = len(key) + 1 + len(old_value)
        replacement = f"{key}={value}"[:slot].ljust(slot, " ")
        encoded = replacement.encode("utf-16-le")
        ctypes.memmove(ctypes.c_void_p(write_base + offset), encoded, len(encoded))
        return True
    return False


# --------------------------------------------------------------------------
# loader module lists
# --------------------------------------------------------------------------
def iter_modules():
    """Yield ``(base_dll_name, full_dll_name, address_of_entry)``."""
    ldr = peb_struct().Loader
    if not ldr:
        return
    data = PEB_LDR_DATA.from_address(int(ldr))
    head = int(ldr) + PEB_LDR_DATA.InLoadOrderModuleList.offset
    current = int(data.InLoadOrderModuleList.Flink or 0)
    seen = set()
    while current and current != head and current not in seen:
        seen.add(current)
        entry = LDR_DATA_TABLE_ENTRY.from_address(current)
        try:
            base_name = _read_unicode(entry.BaseDllName)
            full_name = _read_unicode(entry.FullDllName)
        except Exception:
            base_name, full_name = "", ""
        yield base_name, full_name, current
        current = int(entry.InLoadOrderLinks.Flink or 0)


def _unlink(list_entry_address: int):
    forward = read_ptr(list_entry_address)
    backward = read_ptr(list_entry_address + ctypes.sizeof(ctypes.c_void_p))
    write_ptr(forward + ctypes.sizeof(ctypes.c_void_p), backward)
    write_ptr(backward, forward)
    return forward, backward


def _relink(list_entry_address: int, forward: int, backward: int) -> None:
    write_ptr(forward + ctypes.sizeof(ctypes.c_void_p), list_entry_address)
    write_ptr(backward, list_entry_address)
    write_ptr(list_entry_address, forward)
    write_ptr(list_entry_address + ctypes.sizeof(ctypes.c_void_p), backward)


_module_records: list[tuple[str, list[tuple[int, int, int]]]] = []


def unlink_module(module_name: str) -> bool:
    """Remove a module from the PEB loader lists (single-process unlink).

    The image stays mapped and ``GetModuleHandle``/``GetProcAddress`` keep
    working; only list walkers stop seeing it.  Restore with
    :func:`relink_module` before shutdown.
    """
    target = module_name.lower()
    for base_name, full_name, entry_address in iter_modules():
        lowered_full = full_name.lower()
        if (base_name.lower() != target
                and not lowered_full.endswith("\\" + target)
                and not lowered_full.endswith("/" + target)):
            continue
        entry = LDR_DATA_TABLE_ENTRY.from_address(entry_address)
        saved = []
        for links in (entry.InLoadOrderLinks, entry.InMemoryOrderLinks,
                      entry.InInitializationOrderLinks):
            address = ctypes.addressof(links)
            forward, backward = _unlink(address)
            saved.append((address, forward, backward))
        _module_records.append((target, saved))
        return True
    return False


def relink_module(module_name: str | None = None) -> int:
    """Undo :func:`unlink_module`; returns how many modules were restored."""
    restored = 0
    for target, saved in reversed(_module_records):
        if module_name is not None and target != module_name.lower():
            continue
        for address, forward, backward in saved:
            try:
                _relink(address, forward, backward)
            except Exception:
                pass
        restored += 1
    if module_name is None:
        _module_records.clear()
    return restored


# --------------------------------------------------------------------------
# misc process helpers
# --------------------------------------------------------------------------
def query_information(handle, information_class, buffer_size=0x1000):
    buffer = ctypes.create_string_buffer(buffer_size)
    returned = ctypes.c_ulong(0)
    status = nt.NtQueryInformationProcess(ctypes.c_void_p(handle), information_class,
                                          buffer, buffer_size, ctypes.byref(returned))
    if status != 0:
        raise OSError(f"NtQueryInformationProcess({information_class}) failed: {status:#x}")
    return buffer.raw[:returned.value] if returned.value else buffer.raw


def process_command_line(process_handle) -> str:
    """Read another process command line with ``PROCESS_QUERY_LIMITED_INFORMATION``.

    ``ProcessCommandLineInformation`` (class 60) returns a ``UNICODE_STRING``
    followed by the string itself inside the caller's buffer; the code accepts
    both "buffer points into my buffer" and "string right after the struct" so
    it cannot dereference an address that belongs to the other process.
    """
    size = 0x4000
    buffer = ctypes.create_string_buffer(size)
    returned = ctypes.c_ulong(0)
    status = nt.NtQueryInformationProcess(ctypes.c_void_p(process_handle), 60,
                                          buffer, size, ctypes.byref(returned))
    if status != 0:
        return ""
    value = UNICODE_STRING.from_buffer_copy(buffer.raw[:ctypes.sizeof(UNICODE_STRING)])
    if not value.Length:
        return ""
    base = ctypes.addressof(buffer)
    offset = int(value.Buffer or 0) - base
    if 0 <= offset and offset + value.Length <= size:
        return ctypes.wstring_at(base + offset, value.Length // 2)
    tail = buffer.raw[ctypes.sizeof(UNICODE_STRING):ctypes.sizeof(UNICODE_STRING) + value.Length]
    return tail.decode("utf-16-le", "ignore")


def process_heap_alloc(size: int) -> int:
    """Allocate from the process heap (what ``RtlSetEnvironmentVariable`` expects)."""
    if not IS_WINDOWS:
        return 0
    _k32.GetProcessHeap.restype = ctypes.c_void_p
    nt.RtlAllocateHeap.restype = ctypes.c_void_p
    nt.RtlAllocateHeap.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_size_t]
    heap = _k32.GetProcessHeap()
    return int(nt.RtlAllocateHeap(ctypes.c_void_p(heap), 0, size) or 0)


def rwx_supported() -> bool:
    return bool(_stub_pages) or IS_WINDOWS
