"""Stable, per-install disguise names.

Everything the process exposes as a *string* (window class, window title,
mutex name, temp file, log file, shadow runtime path and file name) is derived
from one seed so a single install always looks consistent instead of changing
names every launch - changing names each run is itself a fingerprint.

The seed lives in ``stealth.json`` next to ``main.py``.  Delete that key to
rotate every name on the next start.
"""

from __future__ import annotations

import hashlib
import os
import random

_POOLS = {
    "exe": ["RuntimeHost", "SessionHost", "ConsoleHost", "AppService",
            "ShellHost", "ClientHost", "WorkstationHost"],
    "loader": ["boot", "entry", "session", "launch", "startup", "host"],
    "overlay": ["CanvasHost", "FrameSinkHost", "DesktopLayer", "GlassSurface",
                "CompositorHost", "LayerHost"],
    "log": ["runtime", "session", "service", "activity", "console"],
    "title": ["Notes", "Recorder", "Studio Console", "Workbench", "Kiosk Panel",
              "MediaBar", "Control Panel", "Desk Assistant"],
    "folder": ["Programs", "Cache", "Packages", "Components", "Binaries"],
    "thread": ["Worker", "Pool", "Dispatcher", "Timer", "Queue"],
}

_state: dict = {}
_seed: str = ""


def _hex(rng: random.Random, digits: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(digits))


def install(seed: str | None = None) -> dict:
    """(Re)initialise the name table.  ``seed`` may come from ``stealth.json``."""
    global _seed
    if not seed:
        seed = hashlib.sha256(os.urandom(32)).hexdigest()[:32]
    _seed = seed
    rng = random.Random(seed)
    programs = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                            rng.choice(_POOLS["folder"]))
    exe = rng.choice(_POOLS["exe"])
    loader = rng.choice(_POOLS["loader"])
    _state.clear()
    _state.update({
        "seed": seed,
        "shadow_parent": programs,
        "shadow_dir": os.path.join(programs, _hex(rng, 8)),
        "exe_name": f"{exe}.exe",
        "loader_name": f"{loader}.py",
        "overlay_class": f"{rng.choice(_POOLS['overlay'])}_{_hex(rng, 4)}",
        "gui_title": f"{rng.choice(_POOLS['title'])}",
        "mutex": f"{_hex(rng, 8)}-{_hex(rng, 4)}-{_hex(rng, 4)}-"
                 f"{_hex(rng, 4)}-{_hex(rng, 12)}",
        "temp_prefix": _hex(rng, 6),
        "log_basename": f"{rng.choice(_POOLS['log'])}-{_hex(rng, 4)}",
        "thread_prefix": rng.choice(_POOLS["thread"]),
        "clipboard_class": f"ClipboardHost_{_hex(rng, 4)}",
        "tray_class": f"TrayHost_{_hex(rng, 4)}",
    })
    return dict(_state)


def get(key: str, default=None):
    return _state.get(key, default)


def all_names() -> dict:
    return dict(_state)


def thread_name(original: str) -> str:
    """Map a descriptive thread name onto a neutral one.

    Python sets the native thread description from ``threading.Thread.name``
    (3.10+), so names like ``ok-script`` / ``ExitWatchdog`` end up visible to
    anything that enumerates threads of the process.
    """
    prefix = _state.get("thread_prefix", "Worker")
    if not original:
        return f"{prefix}-000"
    suffix = hashlib.sha1(original.encode("utf-8")).hexdigest()[:3]
    return f"{prefix}-{suffix}"


def sanitize_text(text: str, replacements: dict | None = None) -> str:
    """Scrub paths and product names out of a log line."""
    if not isinstance(text, str):
        return text
    table = replacements or {}
    scrubbed = text
    for needle, logo in table.items():
        if needle and needle in scrubbed:
            scrubbed = scrubbed.replace(needle, logo)
    return scrubbed
