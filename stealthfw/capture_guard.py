"""Capture-side surface.

The app reads the game through WGC / Desktop Duplication / BitBlt.  Two things
matter for detection:

* *which* API is used and how often.  A perfectly periodic ``BitBlt`` or
  ``PrintWindow`` on another process' swapchain is a strong automation signal,
  and both are visible to a driver that hooks the corresponding syscalls.
* our own windows must not show up in a capture the game itself may take.

So: prefer WGC (the API OBS and the Xbox Game Bar use), add a little timing
noise so the cadence is not machine exact, and keep every own window out of
capture.
"""

from __future__ import annotations

import logging
import random
import time

from stealthfw import setting

logger = logging.getLogger("stealthfw.capture")

_rng = random.Random()
_wrapped = False
_jittered_frames = 0


def install() -> str:
    """纯策略层：只提供排序与节拍噪声，不碰 ok 的类。

    真正的挂接在 :func:`stealthfw.adapters.patch_capture_jitter`（运行时包一层），
    所以这里没有副作用，重装也安全。
    """
    if not setting("capture.jitter", True):
        return "jitter off"
    return f"methods={','.join(preferred())}"


def tick() -> None:
    """每采到一帧调用一次：按概率插 1~6ms 抖动，破坏固定节拍。"""
    global _jittered_frames
    if not setting("capture.jitter", True):
        return
    probability = float(setting("capture.sweep_every", 0.125) or 0.0)
    if probability <= 0 or _rng.random() >= probability:
        return
    ceiling = max(float(setting("capture.max_extra_ms", 6.0) or 0.0) / 1000.0, 0.001)
    time.sleep(_rng.uniform(0.001, ceiling))
    _jittered_frames += 1


def preferred() -> list[str]:
    order = setting("capture.prefer", ["WGC", "WGC_HDR", "BitBlt_RenderFull"])
    return [str(item) for item in order if item]


def reorder(methods) -> list:
    """Sort a configured capture list by :func:`preferred` without dropping any."""
    if not methods:
        return methods
    order = {name: index for index, name in enumerate(preferred())}
    indexed = list(enumerate(methods))
    indexed.sort(key=lambda item: (order.get(item[1], len(order)), item[0]))
    return [name for _, name in indexed]


def jitter_sleep(seconds: float) -> float:
    """Sleep ``seconds`` with a small random component."""
    if not setting("capture.jitter", True) or seconds <= 0:
        if seconds > 0:
            time.sleep(seconds)
        return seconds
    total = seconds + _rng.uniform(-min(seconds * 0.1, 0.004), min(seconds * 0.1, 0.004))
    total = max(total, 0.0)
    time.sleep(total)
    return total


def jittered_frames() -> int:
    return _jittered_frames
