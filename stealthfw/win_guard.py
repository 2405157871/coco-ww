"""Windows owned by this process.

The GUI window, the overlay and the tray window are the most visible part of
the tool: a window scanner matches on class name and title, and a periodic
screen capture (the cheap way to detect overlays) sees anything drawn on top of
the game.  This module gives every own window a neutral identity, keeps it out
of the taskbar and Alt+Tab, and asks DWM to leave it out of capture.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import logging
import sys

from stealthfw import naming, setting

logger = logging.getLogger("stealthfw.window")

GWL_EXSTYLE = -20
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_NOACTIVATE = 0x08000000
WS_EX_APPWINDOW = 0x00040000
WDA_NONE = 0
WDA_MONITOR = 1
WDA_EXCLUDEFROMCAPTURE = 0x11

_user32 = ctypes.WinDLL("user32", use_last_error=True) if sys.platform == "win32" else None

# 标题里出现这些串就认为是"带产品名"，需要改名。
_PRODUCT_MARKERS = ("coco-ww", "coco_ww", "ok-ww", "ok_ww", "ok-script", "ok wuthering",
                    "pyappify")

_hardened: set[int] = set()


def install() -> str:
    """Nothing to hook yet - windows are hardened as they are created."""
    if not sys.platform == "win32":
        return "skipped"
    return "ready"


# --------------------------------------------------------------------------
def _get_exstyle(hwnd: int) -> int:
    try:
        return _user32.GetWindowLongPtrW(ctypes.c_void_p(hwnd), GWL_EXSTYLE) or 0
    except Exception:
        return 0


def _set_exstyle(hwnd: int, value: int) -> None:
    _user32.SetWindowLongPtrW(ctypes.c_void_p(hwnd), GWL_EXSTYLE, ctypes.c_void_p(value))


def add_exstyle(hwnd: int, add: int, remove: int = 0) -> bool:
    if not hwnd:
        return False
    try:
        style = _get_exstyle(hwnd)
        new_style = (style | add) & ~remove
        if new_style == style:
            return True
        _set_exstyle(hwnd, new_style)
        # SWP_NOSIZE|SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE|SWP_FRAMECHANGED
        _user32.SetWindowPos(ctypes.c_void_p(hwnd), None, 0, 0, 0, 0,
                             0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020)
        return True
    except Exception:
        logger.debug("add_exstyle failed for %s", hwnd, exc_info=True)
        return False


def set_display_affinity(hwnd: int, mode: int = WDA_EXCLUDEFROMCAPTURE) -> bool:
    """Keep the window out of Desktop Duplication / WGC / PrintWindow output."""
    if not hwnd:
        return False
    try:
        if _user32.SetWindowDisplayAffinity(ctypes.c_void_p(hwnd), mode):
            return True
    except Exception:
        logger.debug("SetWindowDisplayAffinity failed", exc_info=True)
    if mode == WDA_EXCLUDEFROMCAPTURE:
        try:
            return bool(_user32.SetWindowDisplayAffinity(ctypes.c_void_p(hwnd), WDA_MONITOR))
        except Exception:
            return False
    return False


def retitle(hwnd: int, title: str | None = None) -> None:
    title = title or naming.get("gui_title") or ""
    if not hwnd or not title:
        return
    try:
        _user32.SetWindowTextW(ctypes.c_void_p(hwnd), wt.LPCWSTR(title))
    except Exception:
        logger.debug("SetWindowTextW failed", exc_info=True)


def class_name(hwnd: int) -> str:
    buffer = ctypes.create_unicode_buffer(256)
    try:
        _user32.GetClassNameW(ctypes.c_void_p(hwnd), buffer, 256)
    except Exception:
        return ""
    return buffer.value


def title_of(hwnd: int) -> str:
    buffer = ctypes.create_unicode_buffer(512)
    try:
        _user32.GetWindowTextW(ctypes.c_void_p(hwnd), buffer, 512)
    except Exception:
        return ""
    return buffer.value


# --------------------------------------------------------------------------
def harden_window(hwnd: int, *, title: str | None = None, toolwindow: bool | None = None,
                  hide_from_capture: bool | None = None, no_activate: bool = False) -> dict:
    """Apply the disguise to one HWND.  Returns the applied flags."""
    applied = {}
    if not hwnd:
        return applied
    if toolwindow is None:
        toolwindow = setting("window.toolwindow", True)
    if hide_from_capture is None:
        hide_from_capture = setting("window.hide_from_capture", True)
    if toolwindow:
        remove = WS_EX_APPWINDOW
        add = WS_EX_TOOLWINDOW | (WS_EX_NOACTIVATE if no_activate else 0)
        applied["toolwindow"] = add_exstyle(hwnd, add, remove)
    if hide_from_capture:
        applied["capture_excluded"] = set_display_affinity(hwnd)
    if title:
        retitle(hwnd, title)
        applied["title"] = title_of(hwnd)
    elif setting("window.disguise_title", True):
        # 只有标题里带产品名才改；普通对话框保持原样。
        current = title_of(hwnd)
        if current and any(marker in current.lower() for marker in _PRODUCT_MARKERS):
            retitle(hwnd, setting("window.title") or naming.get("gui_title"))
            applied["title"] = title_of(hwnd)
    _hardened.add(hwnd)
    return applied


def harden_qt_window(window, *, title: str | None = None, no_activate: bool = False) -> dict:
    """Same as :func:`harden_window` for a ``QWidget``."""
    try:
        hwnd = int(window.winId())
    except Exception:
        return {}
    return harden_window(hwnd, title=title, no_activate=no_activate)


def harden_overlay(window) -> dict:
    return harden_qt_window(window, no_activate=True)


def own_windows() -> list[int]:
    """Top level windows of this process."""
    if sys.platform != "win32":
        return []
    import win32gui
    import win32process

    pid = _current_pid()
    found: list[int] = []

    def callback(hwnd, _):
        try:
            _thread, window_pid = win32process.GetWindowThreadProcessId(hwnd)
        except Exception:
            return True
        if window_pid == pid:
            found.append(hwnd)
        return True

    try:
        win32gui.EnumWindows(callback, None)
    except Exception:
        logger.debug("EnumWindows failed", exc_info=True)
    return found


def _current_pid() -> int:
    import os
    return os.getpid()


def harden_own_windows() -> int:
    """Sweep every own window once (Qt creates some after the first call)."""
    count = 0
    for hwnd in own_windows():
        if hwnd in _hardened:
            continue
        try:
            current_title = title_of(hwnd)
            # 只给"带产品名"的窗口改名。对话框（报错、确认框）保留自己的标题，
            # 全部改成同一个名字本身就是新的特征。
            needs_title = bool(current_title) and any(
                marker in current_title.lower() for marker in _PRODUCT_MARKERS)
            harden_window(hwnd, title=(setting("window.title")
                                       or naming.get("gui_title"))
                          if needs_title else "")
            count += 1
        except Exception:
            logger.debug("harden %s failed", hwnd, exc_info=True)
    return count
