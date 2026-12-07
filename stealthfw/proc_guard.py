"""How this process talks *about* other processes.

Two rules:

* never hold more access rights than needed.  ``psutil.Process.cmdline()``
  opens with ``PROCESS_QUERY_INFORMATION | PROCESS_VM_READ``; asking for
  ``PROCESS_VM_READ`` on a protected game is exactly what a kernel module
  reports as an attempt to inspect it.  Everything here uses
  ``PROCESS_QUERY_LIMITED_INFORMATION`` and closes the handle immediately.
* command lines are only read when a caller actually needs them.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import logging
import os
import sys

from stealthfw import native

logger = logging.getLogger("stealthfw.process")

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_QUERY_INFORMATION = 0x0400

# AntiCheatExpert (the module Wuthering Waves ships), plus the generic
# components it drops next to the game.
ACE_MARKERS = (
    "sguard64", "sguardsvc64", "sguardhelper", "ace-guard", "ace-tray",
    "ace-game", "ace-base", "anticheatexpert", "aceclient",
)

_k32 = ctypes.WinDLL("kernel32", use_last_error=True) if sys.platform == "win32" else None


def _bind():
    if not sys.platform == "win32":
        return
    _k32.OpenProcess.restype = ctypes.c_void_p
    _k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _k32.QueryFullProcessImageNameW.restype = wt.BOOL
    _k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, wt.DWORD,
                                                wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]


_bind()


def open_query(pid: int):
    handle = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    return handle or None


def exe_path(pid: int) -> str:
    handle = open_query(pid)
    if not handle:
        return ""
    try:
        size = wt.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if _k32.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0, buffer,
                                           ctypes.byref(size)):
            return buffer.value
        return ""
    finally:
        _k32.CloseHandle(ctypes.c_void_p(handle))


def image_name(pid: int) -> str:
    path = exe_path(pid)
    return os.path.basename(path) if path else ""


def command_line(pid: int) -> str:
    handle = open_query(pid)
    if not handle:
        return ""
    try:
        return native.process_command_line(handle)
    except Exception:
        return ""
    finally:
        _k32.CloseHandle(ctypes.c_void_p(handle))


def window_process(hwnd: int, with_cmdline: bool = False):
    """``(name, full_path, cmdline)`` for a window without touching its memory."""
    try:
        import win32process
        _thread, pid = win32process.GetWindowThreadProcessId(hwnd)
    except Exception:
        return "", "", ""
    if not pid:
        return "", "", ""
    path = exe_path(pid)
    name = os.path.basename(path) if path else ""
    cmdline = command_line(pid) if with_cmdline else ""
    return name, path, cmdline


def running_processes() -> list[tuple[int, str]]:
    """``[(pid, image_name)]`` using a toolhelp snapshot (no VM reads)."""
    if not sys.platform == "win32":
        return []
    entries = []
    try:
        _k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        snapshot = _k32.CreateToolhelp32Snapshot(0x00000002, 0)  # SNAP_PROCESS
        if not snapshot or snapshot == ctypes.c_void_p(-1).value:
            return []
        PROCESSENTRY32W = type("PROCESSENTRY32W", (ctypes.Structure,), {
            "_fields_": [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                         ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                         ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                         ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long),
                         ("dwFlags", wt.DWORD), ("szExeFile", wt.WCHAR * 260)]})
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if _k32.Process32FirstW(ctypes.c_void_p(snapshot), ctypes.byref(entry)):
            while True:
                entries.append((int(entry.th32ProcessID), entry.szExeFile))
                if not _k32.Process32NextW(ctypes.c_void_p(snapshot), ctypes.byref(entry)):
                    break
        _k32.CloseHandle(ctypes.c_void_p(snapshot))
    except Exception:
        logger.debug("process snapshot failed", exc_info=True)
    return entries


def ace_processes() -> list[str]:
    hits = []
    for _pid, name in running_processes():
        lowered = (name or "").lower()
        if any(marker in lowered for marker in ACE_MARKERS):
            hits.append(name)
    return sorted(set(hits))


def is_elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def install() -> str:
    if not sys.platform == "win32":
        return "skipped"
    ace = ace_processes()
    detail = f"ace={','.join(ace) if ace else 'absent'}"
    if not is_elevated():
        detail += " elevated=no"
    return detail
