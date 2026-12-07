"""Process identity: what the PEB tells everyone about this runtime.

A kernel driver or a user-mode scanner usually reads the identity of a process
from four places:

* ``PEB.ProcessParameters.CommandLine``   - what was executed + arguments
* ``PEB.ProcessParameters.Environment``   - launcher variables, install path
* ``PEB.ProcessParameters.CurrentDirectory``
* ``PEB.Ldr`` module lists                - ``python312.dll`` is a giveaway

The functions here rewrite the first three and unlink chosen modules from the
fourth.  Nothing is patched in the Python runtime itself, so behaviour and
performance stay identical.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import threading

from stealthfw import native, naming, setting

logger = logging.getLogger("stealthfw.identity")

_APP_MARKERS = ("coco-ww", "coco_ww", "ok-ww", "ok_ww", "ok-wuthering-waves", "ok-script",
                "pyappify")
_ENV_NAME_MARKERS = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE",
                     "PYTHONEXECUTABLE", "VIRTUAL_ENV", "CONDA_PREFIX",
                     "CONDA_DEFAULT_ENV", "PIP_INDEX_URL", "PIP_TARGET")
_ENV_DROP_EXACT = set()
# Path-like variables must never be dropped: subprocess launches (adb, game
# start, mklink) depend on them.  Offending components are removed instead.
_ENV_PATH_LIKE = {"PATH", "PSMODULEPATH", "PATHEXT", "PYTHONPATH", "LIB", "INCLUDE"}

_restore_actions: list = []
_k32 = ctypes.WinDLL("kernel32", use_last_error=True) if sys.platform == "win32" else None


# --------------------------------------------------------------------------
def _contains_marker(text: str) -> bool:
    lowered = (text or "").lower()
    return any(marker in lowered for marker in _APP_MARKERS)


def scrub_command_line() -> str:
    """Replace the recorded command line with the shadow launcher equivalent."""
    if not native.IS_WINDOWS:
        return "skipped"
    original = native.command_line()
    if not original:
        return "empty"
    if not _contains_marker(original):
        return "clean"
    exe = os.path.abspath(sys.executable)
    loader = os.path.join(os.path.dirname(exe), naming.get("loader_name") or "boot.py")
    replacement = f'"{exe}" "{loader}"'
    if not native.set_command_line(replacement):
        return "failed"
    return "rewritten"


def _rebuild_environment(entries) -> bool:
    """Write a filtered environment block and point the PEB at it.

    The new block must come from the *process heap*: ``SetEnvironmentVariableW``
    and ``RtlSetEnvironmentVariable`` resize the ``ProcessParameters->Environment``
    block with ``RtlReAllocateHeap(GetProcessHeap())``.  Pointing the PEB at a
    ``VirtualAlloc`` buffer makes the first later environment write corrupt the
    heap, which is why the block is allocated with ``RtlAllocateHeap`` instead.
    The previous block is intentionally leaked: msvcrt's ``_environ`` and any C
    extension still hold pointers into it, and ``getenv`` must keep working.
    """
    if not entries:
        return False
    payload = bytearray()
    for _offset, name, value in entries:
        payload += f"{name}={value}".encode("utf-16-le") + b"\x00\x00"
    payload += b"\x00\x00"
    size = len(payload) + 0x10
    address = native.process_heap_alloc(size)
    if not address:
        raise OSError("RtlAllocateHeap failed")
    ctypes.memmove(ctypes.c_void_p(address), bytes(payload), len(payload))
    params = native.process_parameters()
    params.Environment = ctypes.c_void_p(address)
    return True


def _shadow_app_json() -> str | None:
    """Innocuous stand-in for ``PYAPPIFY_APP_JSON_PATH`` inside the shadow root."""
    root = naming.get("shadow_dir")
    if not root:
        return None
    candidate = os.path.join(root, "app.json")
    return candidate if os.path.isfile(candidate) else None


def _env_fixups() -> dict:
    """Variables that must stay but whose value itself identifies the install.

    The value is rewritten *in the PEB only*: tools that enumerate the process
    environment see the shadow copy, while Python's own ``os.environ`` keeps the
    real path so ``pyappify`` (and therefore auto-start / update preferences)
    keeps working exactly as before.
    """
    fixups = {}
    stand_in = _shadow_app_json()
    if stand_in:
        fixups["PYAPPIFY_APP_JSON_PATH"] = stand_in
    return fixups


def _sanitize_path_list(value: str, app_dir: str) -> str | None:
    """Drop the components that name the install from a ``;`` separated list."""
    components = [part for part in (value or "").split(";") if part]
    kept = [part for part in components
            if not _contains_marker(part)
            and not (app_dir and app_dir.lower() in part.lower())]
    if len(kept) == len(components):
        return None
    return ";".join(kept)


def scrub_environment() -> str:
    """Drop launcher/tooling variables from the PEB environment block."""
    if not native.IS_WINDOWS:
        return "skipped"
    app_dir = os.path.abspath(os.getcwd())
    fixups = _env_fixups()
    try:
        entries = native.environment_entries()
    except Exception as error:
        return f"read failed: {error}"
    kept, dropped, rewritten = [], [], []
    for entry in entries:
        _offset, name, value = entry
        upper = name.upper()
        if upper in fixups:
            kept.append((entry[0], name, fixups[upper]))
            rewritten.append(name)
            continue
        if upper in _ENV_PATH_LIKE:
            sanitized = _sanitize_path_list(value, app_dir)
            if sanitized is None:
                kept.append(entry)
            else:
                kept.append((entry[0], name, sanitized))
                rewritten.append(name)
            continue
        if upper in _ENV_DROP_EXACT or any(upper.startswith(marker) for marker in _ENV_NAME_MARKERS):
            dropped.append(name)
            continue
        if _contains_marker(value) or (app_dir and app_dir.lower() in (value or "").lower()):
            dropped.append(name)
            continue
        kept.append(entry)
    if not dropped and not rewritten:
        return "clean"
    try:
        if _rebuild_environment(kept):
            for name in dropped:
                os.environ.pop(name, None)
            detail = []
            if dropped:
                detail.append(f"dropped {len(dropped)}: {', '.join(sorted(dropped)[:5])}")
            if rewritten:
                detail.append(f"neutralised {len(rewritten)}: {', '.join(sorted(rewritten))}")
            return "; ".join(detail)
    except Exception as error:
        return f"rebuild failed: {error}"
    return "failed"


def scrub_current_directory() -> str:
    """Point the recorded working directory at the shadow path when it exists."""
    if not native.IS_WINDOWS:
        return "skipped"
    current = native.current_directory()
    if not current:
        return "empty"
    shadow_app = _shadow_app_dir()
    if shadow_app:
        # The junction resolves to the same files, so relative paths keep working
        # while the recorded path no longer names the install.
        if os.path.normcase(os.path.abspath(shadow_app)) != os.path.normcase(
                os.path.abspath(os.getcwd())):
            try:
                os.chdir(shadow_app)
            except OSError as error:
                return f"chdir failed: {error}"
        native.set_current_directory(shadow_app.rstrip("\\") + "\\")
        return "shadow"
    if _contains_marker(current):
        # Without the junction there is nothing safe to point at: a working
        # directory that does not contain the app would break every relative path.
        return "kept (no shadow runtime yet)"
    return "clean"


def spoof_image_path() -> str:
    """Optionally align ``PEB.ImagePathName`` with the running executable.

    A mismatch against the kernel side image name is itself suspicious, so this
    only rewrites the value when the shadow runtime is active - in that case
    the PEB and the kernel already agree and nothing has to change.
    """
    if not native.IS_WINDOWS or not setting("identity.spoof_image_path", False):
        return "off"
    real = os.path.abspath(sys.executable)
    recorded = native.image_path_name()
    if recorded and os.path.normcase(recorded) == os.path.normcase(real):
        return "consistent"
    if _contains_marker(recorded):
        return "kept (kernel mismatch would be worse)"
    return "clean"


def unlink_modules() -> str:
    if not native.IS_WINDOWS:
        return "skipped"
    wanted = setting("identity.unlink_modules", "auto")
    if isinstance(wanted, str):
        if wanted != "auto":
            wanted = [wanted]
        else:
            wanted = _loaded_python_modules()
    unlinked = []
    for name in wanted or []:
        try:
            if native.unlink_module(name):
                unlinked.append(name)
        except Exception as error:
            logger.debug("unlink %s failed: %s", name, error)
    if not unlinked:
        return "none"
    return f"unlinked {', '.join(unlinked)}"


def _loaded_python_modules() -> list[str]:
    """名字形如 python312.dll / python315.dll / python3.dll 的已加载模块。"""
    import re
    pattern = re.compile(r"^python\d*\.dll$", re.IGNORECASE)
    try:
        names = [base for base, _full, _entry in native.iter_modules()]
    except Exception:
        return []
    return [name for name in names if pattern.match(name or "")]


def neutral_thread_names() -> str:
    """Make Python thread names and Win32 thread descriptions nondescript."""
    if not setting("identity.neutral_thread_names", True):
        return "off"
    if not _threading_patched():
        base_init = threading.Thread.__init__

        def __init__(self, *args, **kwargs):  # noqa: N807 - mirrors Thread.__init__
            base_init(self, *args, **kwargs)
            try:
                self.name = naming.thread_name(str(self.name))
            except Exception:
                pass

        __init__._ok_stealth = True
        threading.Thread.__init__ = __init__
    _sync_thread_descriptions()
    return "patched" if _threading_patched() else "failed"


def _threading_patched() -> bool:
    return getattr(threading.Thread.__init__, "_ok_stealth", False)


def _sync_thread_descriptions() -> None:
    """Rename already running threads of this process to neutral descriptions."""
    if not native.IS_WINDOWS:
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        snapshot = k32.CreateToolhelp32Snapshot(0x00000004, 0)  # TH32CS_SNAPTHREAD
        if not snapshot or snapshot == ctypes.c_void_p(-1).value:
            return
        THREADENTRY32 = type("THREADENTRY32", (ctypes.Structure,), {
            "_fields_": [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong),
                         ("th32ThreadID", ctypes.c_ulong), ("th32OwnerProcessID", ctypes.c_ulong),
                         ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                         ("dwFlags", ctypes.c_ulong)]})
        entry = THREADENTRY32()
        entry.dwSize = ctypes.sizeof(THREADENTRY32)
        pid = os.getpid()
        k32.OpenThread.restype = ctypes.c_void_p
        k32.SetThreadDescription.restype = ctypes.c_long
        renamed = 0
        if k32.Thread32First(snapshot, ctypes.byref(entry)):
            while True:
                if entry.th32OwnerProcessID == pid:
                    handle = k32.OpenThread(0x0400, False, entry.th32ThreadID)
                    if handle:
                        if k32.SetThreadDescription(ctypes.c_void_p(handle),
                                                    ctypes.c_wchar_p(
                                                        naming.thread_name(str(renamed)))):
                            renamed += 1
                        k32.CloseHandle(ctypes.c_void_p(handle))
                if not k32.Thread32Next(snapshot, ctypes.byref(entry)):
                    break
        k32.CloseHandle(ctypes.c_void_p(snapshot))
        logger.debug("thread descriptions renamed: %s", renamed)
    except Exception:
        logger.debug("thread description sweep failed", exc_info=True)


# --------------------------------------------------------------------------
def _shadow_app_dir() -> str | None:
    shadow = naming.get("shadow_dir")
    if not shadow:
        return None
    candidate = os.path.join(shadow, "app")
    return candidate if os.path.isdir(candidate) else None


def harden() -> str:
    """Apply every identity step and return a one line summary."""
    if not native.IS_WINDOWS:
        return "skipped"
    parts = []
    for label, func in (("cmdline", scrub_command_line),
                        ("env", scrub_environment),
                        ("cwd", scrub_current_directory),
                        ("image", spoof_image_path),
                        ("modules", unlink_modules),
                        ("threads", neutral_thread_names)):
        try:
            parts.append(f"{label}:{func()}")
        except Exception as error:
            parts.append(f"{label}:failed({type(error).__name__})")
    logger.debug("identity hardened: %s", " ".join(parts))
    return " ".join(parts)
