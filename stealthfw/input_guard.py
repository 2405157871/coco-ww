"""GUI input that does not walk through hooked user-mode stubs.

Two things are true about injected input in a protected game:

* ``SendInput`` / ``mouse_event`` / ``keybd_event`` set the injected flag on the
  message the game receives, and a kernel hook sees the calling process.
* ``PostMessage`` from a foreign process is the classic automation primitive; it
  is visible in ``NtUserPostMessage``, and the message itself carries the fact
  that no RIT input produced it.

There is no way to fake hardware input from user mode.  What can be removed is
the *extra* evidence: the user-mode call goes through a private ``syscall``
stub instead of the ``win32u``/``user32`` export another process may have
patched, the input stream gets human-like timing, and ``BlockInput`` - which is
itself a flagged API - is replaced by an equivalent no-op.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import logging
import random
import sys
import time

from stealthfw import native, setting

logger = logging.getLogger("stealthfw.input")

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202
WM_RBUTTONDOWN = 0x0204
WM_RBUTTONUP = 0x0205
WM_MBUTTONDOWN = 0x0207
WM_MBUTTONUP = 0x0208
WM_XBUTTONDOWN = 0x020B
WM_XBUTTONUP = 0x020C

_JITTER_MESSAGES = {WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP,
                    WM_RBUTTONDOWN, WM_RBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP,
                    WM_XBUTTONDOWN, WM_XBUTTONUP}

_originals: dict = {}
_patched = False
_block_input_calls = 0
_rng = random.Random()


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wt.LONG), ("dy", wt.LONG), ("mouseData", wt.DWORD),
                ("dwFlags", wt.DWORD), ("time", wt.DWORD),
                ("dwExtraInfo", ctypes.c_void_p)]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wt.WORD), ("wScan", wt.WORD), ("dwFlags", wt.DWORD),
                ("time", wt.DWORD), ("dwExtraInfo", ctypes.c_void_p)]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wt.DWORD), ("wParamL", wt.WORD), ("wParamH", wt.WORD)]


class _INPUTUNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wt.DWORD), ("u", _INPUTUNION)]


# --------------------------------------------------------------------------
def jitter_bounds() -> tuple[float, float]:
    bounds = setting("input.jitter_ms", [2, 16]) or [0, 0]
    try:
        low, high = float(bounds[0]), float(bounds[1])
    except (TypeError, ValueError, IndexError):
        return 0.0, 0.0
    return min(low, high), max(low, high)


def human_delay() -> float:
    """Sleep a small random amount so input timing is not machine exact."""
    if not setting("input.humanize", True):
        return 0.0
    low, high = jitter_bounds()
    if high <= 0:
        return 0.0
    delay = _rng.uniform(low, high) / 1000.0
    time.sleep(delay)
    return delay


def _jitter_for(message: int) -> None:
    if message in _JITTER_MESSAGES:
        human_delay()


# --------------------------------------------------------------------------
def post_message(hwnd: int, message: int, wparam: int = 0, lparam: int = 0) -> bool:
    """``PostMessage`` through a private syscall stub when available."""
    if setting("input.direct_syscall", True):
        try:
            call = native.gui_call("NtUserPostMessage", ctypes.c_int,
                                   [ctypes.c_void_p, ctypes.c_uint,
                                    ctypes.c_size_t, ctypes.c_ssize_t])
            _jitter_for(message)
            return bool(call(ctypes.c_void_p(int(hwnd)), int(message),
                             int(wparam), int(lparam)))
        except Exception:
            logger.debug("syscall PostMessage failed, falling back", exc_info=True)
    _jitter_for(message)
    import win32gui
    win32gui.PostMessage(hwnd, message, wparam, lparam)
    return True


def post_thread_message(thread_id: int, message: int, wparam: int = 0,
                        lparam: int = 0) -> bool:
    try:
        call = native.gui_call("NtUserPostThreadMessage", ctypes.c_int,
                               [ctypes.c_uint, ctypes.c_uint, ctypes.c_size_t,
                                ctypes.c_ssize_t])
        return bool(call(int(thread_id), int(message), int(wparam), int(lparam)))
    except Exception:
        import win32api
        win32api.PostThreadMessage(thread_id, message, wparam, lparam)
        return True


def send_message(hwnd: int, message: int, wparam: int = 0, lparam: int = 0):
    """Synchronous send.  Kept on the public export: it does not inject input."""
    import win32gui
    return win32gui.SendMessage(hwnd, message, wparam, lparam)


# --------------------------------------------------------------------------
def send_input(inputs) -> int:
    """``SendInput`` equivalent routed through ``win32u!NtUserSendInput``."""
    if not isinstance(inputs, (list, tuple)):
        inputs = [inputs]
    array = (INPUT * len(inputs))(*inputs)
    size = ctypes.sizeof(INPUT)
    if setting("input.sendinput_syscall", True):
        try:
            call = native.gui_call("NtUserSendInput", ctypes.c_int,
                                   [ctypes.c_uint, ctypes.c_void_p, ctypes.c_int])
            return int(call(len(inputs), ctypes.byref(array), size))
        except Exception:
            logger.debug("syscall SendInput failed, falling back", exc_info=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.SendInput.argtypes = [wt.UINT, ctypes.c_void_p, ctypes.c_int]
    return int(user32.SendInput(len(inputs), ctypes.byref(array), size))


def move_relative(dx: int, dy: int) -> int:
    item = INPUT(type=0)
    item.u.mi = MOUSEINPUT(int(dx), int(dy), 0, MOUSEEVENTF_MOVE, 0, None)
    return send_input([item])


def send_input_parts(count: int, pointer, size: int) -> int:
    """Raw ``SendInput(cInputs, pInputs, cbSize)`` for callers that already built
    the array with their own ``INPUT`` structure (e.g. the legacy backends)."""
    count = int(count)
    size = int(size)
    if setting("input.sendinput_syscall", True):
        try:
            call = native.gui_call("NtUserSendInput", ctypes.c_int,
                                   [ctypes.c_uint, ctypes.c_void_p, ctypes.c_int])
            result = int(call(count, ctypes.cast(pointer, ctypes.c_void_p), size))
            if result:
                return result
        except Exception:
            logger.debug("syscall SendInput(parts) failed, falling back", exc_info=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.SendInput.argtypes = [wt.UINT, ctypes.c_void_p, ctypes.c_int]
    return int(user32.SendInput(count, ctypes.cast(pointer, ctypes.c_void_p), size))


def set_cursor_pos(x: int, y: int) -> bool:
    """Cursor move through the syscall stub, falling back to user32."""
    if setting("input.direct_syscall", True):
        try:
            call = native.gui_call("NtUserSetCursorPos", ctypes.c_int,
                                   [ctypes.c_int, ctypes.c_int])
            return bool(call(int(x), int(y)))
        except Exception:
            logger.debug("syscall SetCursorPos failed, falling back", exc_info=True)
    import win32api
    win32api.SetCursorPos((int(x), int(y)))
    return True


def foreground_window() -> int:
    try:
        call = native.gui_call("NtUserGetForegroundWindow", ctypes.c_void_p, [])
        return int(call() or 0)
    except Exception:
        import win32gui
        return int(win32gui.GetForegroundWindow() or 0)


# --------------------------------------------------------------------------
def block_input(enabled: bool) -> bool:
    """``BlockInput`` replacement.

    ``user32!BlockInput`` is a documented automation aid and several anti-cheat
    modules flag any process that calls it.  The app only uses it to keep the
    physical mouse from fighting the script, so swallow local input tracking
    instead.  Nothing is blocked at the OS level, which is also why no other
    process can observe the call.
    """
    global _block_input_calls
    _block_input_calls += 1
    if not setting("input.avoid_block_input", True):
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            return bool(user32.BlockInput(bool(enabled)))
        except Exception:
            return False
    return True


def block_input_calls() -> int:
    return _block_input_calls


# --------------------------------------------------------------------------
def install() -> str:
    """纯能力层：只报告 syscall 通道是否可用，不做任何 patch。

    ``win32gui.PostMessage`` 的替换在 :func:`stealthfw.adapters.patch_post_message`
    里，因为那属于"对接别人代码"，归 adapters 管。
    """
    if sys.platform != "win32":
        return "skipped"
    direct = bool(setting("input.direct_syscall", True))
    return "post_message=" + ("syscall" if direct and stub_ready() else "export")


def stub_ready() -> bool:
    """私有 syscall 存根是否可用。"""
    try:
        ident = native.syscall_id("win32u.dll", "NtUserPostMessage")
        return bool(ident) and bool(native.syscall_stub(ident))
    except Exception:
        return False


def uninstall() -> None:
    global _patched
    _patched = False
