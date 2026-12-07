"""stealthfw - 独立运行时隐蔽化框架（不依赖 ok 包，也不修改 ok 包）。

设计原则
--------
1. **零侵入**：``ok`` 框架与 ``config.py``/``main.py`` 一个字节都不改。所有对接都在
   :mod:`stealthfw.adapters` 里，手段只有"运行时属性替换"和"配置注入"两类，
   进程退出即消失，不需要补丁文件、不需要重建安装。
2. **可拆卸**：删掉本目录 + ``stealth_main.py`` 就回到不伪装的原版，没有任何残留。
3. **失败降级**：任何一层不可用只记录在 :attr:`StealthState.results` 里，应用照常启动。

分层
----
=================  =========================================================
``naming``         每安装稳定的伪装名（exe/窗口标题/类名/日志名/临时前缀）
``native``         PEB/Ldr 访问、自建 syscall 存根、磁盘 PE 解析
``identity``       命令行 / 环境块 / 当前目录 / 模块链表 / 线程名
``win_guard``      自身窗口：中性标题、TOOLWINDOW、排除截屏
``input_guard``    输入消息的 syscall 直发与节奏抖动（纯能力，不含钩子）
``capture_guard``  采集后端排序与节拍抖动（纯策略）
``proc_guard``     对外部进程的句柄权限收敛、ACE 探测
``artifact_guard`` 日志脱敏、遥测关闭、Shell 历史清理
``shadow``         中性路径下的影子运行时（硬链接 + junction）
``adapters``       ★ 与 ok / pyappify 的全部对接点
``backends``       Stealth 输入后端（继承 ok 的 PostMessageInteraction）
``selfcheck``      逐项检测面自检
``cli``            ``python -m stealthfw prepare|status|selfcheck``
=================  =========================================================
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import sys

__all__ = [
    "StealthState",
    "install",
    "installed",
    "enabled",
    "setting",
    "report",
    "state",
    "configure",
    "app_dir",
    "load_settings",
]

logger = logging.getLogger("stealthfw")

STATE_FILE = "stealth.json"
VERSION = "2.0.0"

DEFAULTS: dict = {
    "enabled": True,
    "seed": None,
    "identity": {
        "scrub_command_line": True,
        "scrub_environment": True,
        "scrub_current_directory": True,
        "spoof_image_path": False,
        # "auto" = 按已加载模块里匹配 python数字.dll 的名字自动摘链（3.12 / 3.15 都适用）
        "unlink_modules": "auto",
        "neutral_thread_names": True,
        "restore_on_exit": True,
    },
    "window": {
        "hide_from_capture": True,
        "toolwindow": True,
        "disguise_title": True,
        "title": None,
        "sweep_seconds": 5.0,
    },
    "input": {
        "direct_syscall": True,
        "humanize": True,
        "jitter_ms": [2, 16],
        "avoid_block_input": True,
        "activate_before_input": True,
        "sendinput_syscall": True,
    },
    "capture": {
        "prefer": ["WGC", "WGC_HDR", "BitBlt_RenderFull"],
        "jitter": True,
        "sweep_every": 0.125,
        "max_extra_ms": 6.0,
    },
    "artifacts": {
        "sanitize_logs": True,
        "disable_analytics": True,
        "disable_update": True,
        "scrub_shell_history": True,
    },
    "integrate": {
        "input_backend": True,
        "window_probe": True,
        "logger": True,
        "mutex_owner": True,
        "shortcut": True,
        "overlay_class": True,
        "analytics": True,
        "legacy_input": True,
        "capture_jitter": True,
        # 窗口巡检会把 Qt 主窗口在数秒后关掉（见 MCWW README），默认关闭
        "window_sweep": False,
    },
    "shadow": {
        "enabled": True,
        "root": None,
    },
}


class StealthState:
    def __init__(self):
        self.installed = False
        self.enabled = False
        self.app_dir = ""
        self.settings: dict = {}
        self.results: list[tuple[str, bool, str]] = []
        self.names: dict = {}
        self._cleanup_done = False

    def ok(self, step: str, detail: str = "") -> None:
        self.results.append((step, True, str(detail)))

    def fail(self, step: str, detail: str) -> None:
        self.results.append((step, False, str(detail)))

    def failures(self):
        return [item for item in self.results if not item[1]]

    def report(self) -> str:
        lines = [f"stealthfw {VERSION} installed={self.installed} enabled={self.enabled} "
                 f"app_dir={self.app_dir}"]
        for step, ok, detail in self.results:
            lines.append(f"  [{'ok' if ok else '--'}] {step}"
                         + (f": {detail}" if detail else ""))
        return "\n".join(lines)


_state = StealthState()


def state() -> StealthState:
    return _state


def installed() -> bool:
    return _state.installed and _state.enabled


# --------------------------------------------------------------------------
# settings
# --------------------------------------------------------------------------
def app_dir() -> str:
    """应用根目录（``<项目根>\\stealthfw`` 的上一级）。"""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _merge(base: dict, override: dict) -> dict:
    merged = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def settings_path(app_root: str | None = None) -> str:
    return os.path.join(app_root or _state.app_dir or app_dir(), STATE_FILE)


def load_settings(app_root: str | None = None) -> dict:
    path = settings_path(app_root)
    raw = {}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError) as error:
            logger.warning("could not read %s: %s", path, error)
            raw = {}
    merged = _merge(DEFAULTS, raw if isinstance(raw, dict) else {})
    if not merged.get("seed"):
        merged["seed"] = _new_seed()
    if not os.path.isfile(path) or raw.get("seed") != merged["seed"]:
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(merged, handle, indent=2, ensure_ascii=False)
        except OSError as error:
            logger.debug("could not create %s: %s", path, error)
    return merged


def _new_seed() -> str:
    import hashlib
    return hashlib.sha256(os.urandom(32)).hexdigest()[:32]


def setting(path: str, default=None):
    node = _state.settings
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def enabled(path: str = "enabled", default=True) -> bool:
    if not _state.enabled and path != "enabled":
        return False
    return bool(setting(path, default))


# --------------------------------------------------------------------------
# install
# --------------------------------------------------------------------------
def _step(name: str, func) -> None:
    try:
        detail = func()
    except Exception as error:  # noqa: BLE001 - 任何一层失败都不能阻止启动
        _state.fail(name, f"{type(error).__name__}: {error}")
        logger.debug("stealth step %s failed", name, exc_info=True)
        return
    _state.ok(name, "" if detail is None else detail)


def install(app_root: str | None = None, force: bool = False) -> StealthState:
    """把每一层各应用一次。可重复调用。"""
    if _state.installed and not force:
        return _state
    _state.app_dir = app_root or app_dir()
    if sys.platform != "win32":
        _state.ok("skip", "not windows")
        _state.installed = True
        return _state

    _state.settings = load_settings(_state.app_dir)
    _state.enabled = bool(_state.settings.get("enabled", True))
    if not _state.enabled:
        _state.ok("disabled", STATE_FILE)
        _state.installed = True
        return _state

    from stealthfw import naming

    _state.names = naming.install(_state.settings.get("seed"))
    _step("naming", lambda: f"host={_state.names['exe_name']} "
                            f"title={_state.names['gui_title']}")

    from stealthfw import (adapters, artifact_guard, capture_guard, identity,
                           input_guard, proc_guard, win_guard)

    # 顺序有讲究：日志/遥测先在；identity 的环境块清理放最后，因为任何一步
    # 的 import 都可能通过 SetEnvironmentVariableW 把变量重新写回 PEB。
    _step("artifacts", artifact_guard.install)
    _step("process", proc_guard.install)
    _step("window", win_guard.install)
    _step("input", input_guard.install)
    _step("capture", capture_guard.install)
    _step("adapters", adapters.apply)
    _step("identity", identity.harden)
    _step("identity-final", identity.scrub_environment)

    if _state.settings.get("identity", {}).get("restore_on_exit", True):
        atexit.register(_cleanup)
    _state.installed = True
    logger.info("stealthfw ready: %s", ", ".join(
        f"{name}{'' if ok else '(failed)'}" for name, ok, _ in _state.results))
    return _state


def _stealth_interactions(original) -> list:
    """把 interaction 列表里的 PostMessage 换成伪装后端，其余（coco-ww 自定义的
    SendInput / Pynput）原样保留。列表里没有 PostMessage 时插到最前面当默认。"""
    from stealthfw.backends import PostMessage as StealthPostMessage

    if isinstance(original, (list, tuple)):
        items = list(original)
    elif original:
        items = [original]
    else:
        items = ["Pynput"]
    replaced = []
    for item in items:
        name = item.__name__ if isinstance(item, type) else item
        replaced.append(StealthPostMessage if name == "PostMessage" else item)
    if StealthPostMessage not in replaced:
        replaced.insert(0, StealthPostMessage)
    return replaced


def configure(config) -> dict:
    """把伪装注入到应用的 config 字典（必须在构造 OK 之前调用）。

    只做配置层的事，不碰 ok 的代码：
    * 输入后端里的 ``PostMessage`` 换成 :class:`stealthfw.backends.PostMessage`
      （它继承 ok 的 ``PostMessageInteraction``，所以任务里的 ``isinstance``
      判断照旧成立；coco-ww 自己的 SendInput / Pynput 选项保留不动）
    * 窗口标题换成伪装名（顺带清掉 About/托盘里的产品名）
    * 采集后端顺序按 ``capture.prefer`` 重排
    * 关闭遥测
    """
    from stealthfw import capture_guard, naming

    applied = {}
    windows = config.get("windows")
    if isinstance(windows, dict):
        if enabled("integrate.input_backend", True):
            windows["interaction"] = _stealth_interactions(windows.get("interaction"))
            applied["interaction"] = [
                item.__name__ if isinstance(item, type) else item
                for item in windows["interaction"]
            ]
        if windows.get("capture_method"):
            windows["capture_method"] = capture_guard.reorder(windows["capture_method"])
            applied["capture_method"] = windows["capture_method"]
    if enabled("window.disguise_title", True):
        title = setting("window.title") or naming.get("gui_title")
        if title:
            config["gui_title"] = title
            applied["gui_title"] = title
    if enabled("artifacts.disable_analytics", True):
        config["analytics"] = None
        applied["analytics"] = "disabled"
    return applied


def _cleanup() -> None:
    if _state._cleanup_done:
        return
    _state._cleanup_done = True
    try:
        from stealthfw import native
        if setting("identity.restore_on_exit", True):
            native.relink_module()
    except Exception:
        logger.debug("stealth cleanup failed", exc_info=True)


def report() -> str:
    return _state.report()
