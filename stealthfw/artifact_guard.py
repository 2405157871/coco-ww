"""Artifacts left on disk, in the registry and on the wire.

None of this is input injection or window handling - it is the residue that
turns up in a manual review or in an anti-cheat's "suspicious software" scan:

* log files named after the tool, full of install paths and window titles
* ``UserAssist`` / ``Recent`` entries pointing at the tool and the game
* telemetry and update traffic to the project's own endpoints
* the product name inside every log line

The log sanitizer also keeps working for plugin and task code because it is
applied at ``logging.LogRecord.getMessage`` level, not per handler.
"""

from __future__ import annotations

import logging
import os
import sys

from stealthfw import naming, setting

logger = logging.getLogger("stealthfw.artifacts")

_SANITIZE_MARKERS = ("coco-ww", "coco_ww", "ok-ww", "ok_ww", "ok-wuthering-waves",
                     "ok-script", "ok_script", "pyappify")
_patched = False
_scrubbed: list[str] = []


def sanitize(text):
    """Replace tool names and absolute paths with neutral placeholders."""
    if not setting("artifacts.sanitize_logs", True) or not isinstance(text, str):
        return text
    result = text
    lowered = result.lower()
    for marker in _SANITIZE_MARKERS:
        if marker in lowered:
            index = lowered.find(marker)
            while index >= 0:
                result = result[:index] + "runtime" + result[index + len(marker):]
                lowered = result.lower()
                index = lowered.find(marker, index + len("runtime"))
    home = os.path.expanduser("~")
    if home and home in result:
        result = result.replace(home, "<home>")
    app_dir = os.getcwd()
    if app_dir and app_dir in result:
        result = result.replace(app_dir, "<app>")
    return result


def sanitize_logs() -> str:
    """Install the sanitizer once, at record level so every handler benefits."""
    global _patched
    if _patched:
        return "already"
    if not setting("artifacts.sanitize_logs", True):
        return "off"
    original = logging.LogRecord.getMessage

    def get_message(self):
        return sanitize(original(self))

    get_message._sfw = True
    logging.LogRecord.getMessage = get_message
    _patched = True
    return "record-level"


# --------------------------------------------------------------------------
def disable_analytics() -> str:
    """遥测的关闭点在 adapters（那里才是"改别人代码"的地方）。

    这里只负责把 config 里的 analytics 置空（见 :func:`stealthfw.configure`），
    所以本层没有任何副作用。
    """
    if not setting("artifacts.disable_analytics", True):
        return "off"
    return "delegated-to-adapters"


def disable_update() -> str:
    """Turn off the launcher's silent upgrade path (manual updates still work).

    The value comes from the launcher (``PYAPPIFY_UPGRADEABLE=0``).  It is not
    re-set here on purpose: writing ``os.environ`` goes through
    ``SetEnvironmentVariableW``, which re-creates the variable inside the PEB
    block the identity layer just cleaned.
    """
    if not setting("artifacts.disable_update", True):
        return "off"
    return f"launcher({os.environ.get('PYAPPIFY_UPGRADEABLE', 'unset')})"


# --------------------------------------------------------------------------
def _candidate_roots() -> list[str]:
    roots = {os.getcwd()}
    shadow = naming.get("shadow_dir")
    if shadow:
        roots.add(shadow)
    return [root for root in roots if root]


def _matches(path_text: str) -> bool:
    lowered = (path_text or "").lower()
    if any(marker in lowered for marker in _SANITIZE_MARKERS):
        return True
    return any(root.lower() in lowered for root in _candidate_roots())


def scrub_recent() -> str:
    """Delete recent-items shortcuts that point at this runtime."""
    if not setting("artifacts.scrub_shell_history", True):
        return "off"
    recent = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Recent")
    if not os.path.isdir(recent):
        return "no recent folder"
    removed = 0
    for name in os.listdir(recent):
        if not name.lower().endswith(".lnk"):
            continue
        full = os.path.join(recent, name)
        try:
            with open(full, "rb") as handle:
                blob = handle.read()
        except OSError:
            continue
        text = blob.decode("utf-16-le", "ignore") + blob.decode("latin-1", "ignore")
        if _matches(text):
            try:
                os.unlink(full)
                removed += 1
            except OSError:
                pass
    return f"removed {removed}"


def scrub_userassist() -> str:
    """Remove UserAssist counters recorded for this runtime (ROT13 encoded)."""
    if not setting("artifacts.scrub_shell_history", True):
        return "off"
    try:
        import codecs
        import winreg
    except ImportError:
        return "skipped"
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    removed = 0
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                guid = winreg.EnumKey(root, index)
                path = fr"{guid}\Count"
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, fr"{base}\{path}", 0,
                                        winreg.KEY_READ | winreg.KEY_SET_VALUE) as count:
                        names = [winreg.EnumValue(count, i)[0]
                                 for i in range(winreg.QueryInfoKey(count)[1])]
                        for value_name in names:
                            decoded = codecs.decode(value_name, "rot_13")
                            if _matches(decoded):
                                try:
                                    winreg.DeleteValue(count, value_name)
                                    removed += 1
                                except OSError:
                                    pass
                except OSError:
                    continue
    except OSError:
        return "no userassist"
    return f"removed {removed}"


def install() -> str:
    if sys.platform != "win32":
        return "skipped"
    parts = [f"logs:{sanitize_logs()}", f"analytics:{disable_analytics()}",
             f"update:{disable_update()}"]
    try:
        parts.append(f"recent:{scrub_recent()}")
    except Exception as error:
        parts.append(f"recent:failed({type(error).__name__})")
    try:
        parts.append(f"userassist:{scrub_userassist()}")
    except Exception as error:
        parts.append(f"userassist:failed({type(error).__name__})")
    _scrubbed.extend(parts)
    return " ".join(parts)
