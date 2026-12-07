"""与 ok / 框架的全部对接点。

**这是本框架唯一碰别人代码的地方，且只做运行时属性替换**：不写文件、不打补丁、
退出即消失。删掉本包就能回到原版行为。

每一项都满足三个条件：
1. 目标函数/属性在调用点才解析（``from x import y`` 之后解析不到，必须 patch 模块属性）；
2. 每个替换都带 ``_sfw`` 标记，重复安装直接跳过；
3. 失败只记录，不抛出——应用照常运行。

对接清单（括号里是 coco-ww 这一版 ok-script 的差异）
--------
====================  ====================================================  ==========================
步骤                  手段                                                  解决什么
====================  ====================================================  ==========================
``input``             ``win32gui.PostMessage`` 换成 syscall 直发            输入注入链路可被用户态钩子记录
``window_probe``      ``ok.util.window.get_exe_by_hwnd`` 换成低权限查询      对游戏进程要 ``PROCESS_VM_READ``
                                                              （这里只有 1 个参数）
``logger``            ``ok.util.logger.config_logger`` 注入中性文件名        日志文件名 ``logs/ok-script.log``
                                                              并同步日志页签的默认路径
``mutex_owner``       ``ok.util.process`` 三个文件读写函数统一改名          ``%TEMP%\\ok-script-*.pid``
``shortcut``          ``ok.util.process.create_shortcut`` 指向影子宿主       ``ok*.exe`` / 安装目录快捷方式
                                                              （coco-ww 的 pyappify 没有 create_shortcut）
``overlay_class``     ``win32_gdi._window_class_name`` 改值                 覆盖层窗口类名可枚举
``analytics``         ``ok.util.Analytics.Analytics.__init__`` 置空          遥测上报（没有 analytics 配置就跳过）
``legacy_input``      ``user32.BlockInput`` / ``genshin.SendInput`` 替换     旧后端的 ``BlockInput`` 特征
``capture_jitter``    ``BaseCaptureMethod.get_frame`` 包一层计数            采集节拍过于规律
``window_sweep``      后台线程周期扫描自身窗口                               主窗/覆盖层标题与截屏排除
====================  ====================================================  ==========================
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import threading

from stealthfw import enabled, naming, setting

logger = logging.getLogger("stealthfw.adapters")

_steps: list[tuple[str, str]] = []
_restore: list = []


def _remember(action) -> None:
    _restore.append(action)


def apply() -> str:
    """按列表顺序打上所有对接点。"""
    _steps.clear()
    for name, func in (
        ("input", patch_post_message),
        ("window_probe", patch_window_probe),
        ("logger", patch_logger),
        ("mutex_owner", patch_mutex_owner),
        ("shortcut", patch_shortcut),
        ("overlay_class", patch_overlay_class),
        ("analytics", patch_analytics),
        ("legacy_input", patch_legacy_input),
        ("capture_jitter", patch_capture_jitter),
        ("window_sweep", install_window_sweep),
    ):
        try:
            detail = func()
        except Exception as error:  # noqa: BLE001
            detail = f"failed({type(error).__name__}: {error})"
            logger.debug("adapter %s failed", name, exc_info=True)
        _steps.append((name, str(detail)))
    return " ".join(f"{name}:{detail}" for name, detail in _steps)


def applied() -> list[tuple[str, str]]:
    return list(_steps)


# --------------------------------------------------------------------------
# 1. 输入注入：win32gui.PostMessage -> 私有 syscall 存根
# --------------------------------------------------------------------------
def patch_post_message() -> str:
    import win32gui

    from stealthfw import input_guard

    current = win32gui.PostMessage
    if getattr(current, "_sfw", False):
        return "already"
    original = current

    def post_message(hwnd, message, wparam=0, lparam=0):
        try:
            input_guard.post_message(int(hwnd), int(message), int(wparam), int(lparam))
        except Exception:
            logger.debug("syscall PostMessage failed, using export", exc_info=True)
            return original(hwnd, message, wparam, lparam)
        return None

    post_message._sfw = True
    post_message._sfw_original = original
    win32gui.PostMessage = post_message
    _remember(lambda: setattr(win32gui, "PostMessage", original))
    direct = bool(setting("input.direct_syscall", True))
    return "syscall" if direct and input_guard.stub_ready() else "export"


# --------------------------------------------------------------------------
# 2. 外部进程探测：只申请 PROCESS_QUERY_LIMITED_INFORMATION
#    coco-ww 这一版 ok-script 是 get_exe_by_hwnd(hwnd)，只有一个参数。
# --------------------------------------------------------------------------
def patch_window_probe() -> str:
    if not enabled("integrate.window_probe", True):
        return "off"
    from stealthfw import proc_guard

    window = sys.modules.get("ok.util.window")
    if window is None:
        import ok.util.window as window  # noqa: PLC0415 - 延迟到 ok 可导入时
    current = getattr(window, "get_exe_by_hwnd", None)
    if current is None:
        return "missing"
    if getattr(current, "_sfw", False):
        return "already"

    def get_exe_by_hwnd(hwnd):
        try:
            name, path, _cmdline = proc_guard.window_process(hwnd, with_cmdline=True)
            return name, path, _cmdline
        except Exception:
            return "", "", ""

    get_exe_by_hwnd._sfw = True
    get_exe_by_hwnd._sfw_original = current
    window.get_exe_by_hwnd = get_exe_by_hwnd
    _remember(lambda: setattr(window, "get_exe_by_hwnd", current))
    return "limited-access"


# --------------------------------------------------------------------------
# 3. 日志文件名（并让应用内「日志」页签指向同一个文件）
# --------------------------------------------------------------------------
def patch_logger() -> str:
    from ok.util import logger as ok_logger

    current = ok_logger.config_logger
    if getattr(current, "_sfw", False):
        return "already"
    baseline = naming.get("log_basename") or "runtime"

    def config_logger(config=None, name=None):
        return current(config, baseline)

    config_logger._sfw = True
    config_logger._sfw_original = current
    ok_logger.config_logger = config_logger
    _remember(lambda: setattr(ok_logger, "config_logger", current))
    page = _patch_log_page(baseline)
    return f"{baseline} ({page})"


def _patch_log_page(baseline: str) -> str:
    """LogPage 默认写死 logs/ok-script.log，改名后页签会一直空白。"""
    try:
        from ok.ui.qt.shell import log_page as page_module
    except Exception as error:  # Qt 没装/控制台模式：只影响页签，不影响运行
        logger.debug("log page not patched: %s", error)
        return "page skipped"
    original = page_module.LogPage.__init__
    if getattr(original, "_sfw", False):
        return "page already"

    def __init__(self, log_file=None, parent=None):
        if log_file is None:
            log_file = os.path.join(os.getcwd(), "logs", baseline + ".log")
        original(self, log_file, parent)

    __init__._sfw = True
    __init__._sfw_original = original
    page_module.LogPage.__init__ = __init__
    _remember(lambda: setattr(page_module.LogPage, "__init__", original))
    return "page patched"


# --------------------------------------------------------------------------
# 4. 单实例互斥体的临时文件
# --------------------------------------------------------------------------
def patch_mutex_owner() -> str:
    from ok.util import process as ok_process

    prefix = naming.get("temp_prefix") or "session"

    def disguise(path):
        if not isinstance(path, str):
            return path
        return path.replace("ok-script-", prefix + "-").replace(".pid", ".tmp")

    patched = []
    for attr in ("_read_owner_info", "_read_owner_pid", "_retain_mutex"):
        current = getattr(ok_process, attr, None)
        if current is None or getattr(current, "_sfw", False):
            continue
        if attr == "_retain_mutex":
            def wrapper(handle, owner_file, gui=False, _original=current):
                return _original(handle, disguise(owner_file), gui)
        else:
            def wrapper(owner_file, *args, _original=current, **kwargs):
                return _original(disguise(owner_file), *args, **kwargs)
        wrapper._sfw = True
        wrapper._sfw_original = current
        setattr(ok_process, attr, wrapper)
        _remember(lambda a=attr, c=current: setattr(ok_process, a, c))
        patched.append(attr)
    return ",".join(patched) or "nothing-to-patch"


# --------------------------------------------------------------------------
# 5. 快捷方式：指向影子宿主，名字就是中性宿主名
# --------------------------------------------------------------------------
def _shadow_host():
    root = naming.get("shadow_dir")
    exe = naming.get("exe_name")
    loader = naming.get("loader_name")
    if not (root and exe and loader):
        return None
    host = os.path.join(root, exe)
    entry = os.path.join(root, loader)
    if not (os.path.isfile(host) and os.path.isfile(entry)):
        return None
    return host, entry


def patch_shortcut() -> str:
    """coco-ww 的 pyappify 没有 create_shortcut（在线更新后端只实现版本接口），
    所以这里接管 ok.util.process.create_shortcut：手动建快捷方式时也指向影子宿主。"""
    if not enabled("integrate.shortcut", True):
        return "off"
    from ok.util import process as ok_process

    host = _shadow_host()
    if host is None:
        return "shadow-not-ready"
    current = getattr(ok_process, "create_shortcut", None)
    if current is None:
        return "missing"
    if getattr(current, "_sfw", False):
        return "already"
    host_exe, loader = host

    def create_shortcut(exe_path=None, shortcut_name_post=None, description=None,
                        target_path=None, arguments=None):
        merged = f'"{loader}"'
        if arguments:
            merged += f" {arguments}"
        return current(exe_path or host_exe, shortcut_name_post, description,
                       target_path, merged)

    create_shortcut._sfw = True
    create_shortcut._sfw_original = current
    ok_process.create_shortcut = create_shortcut
    _remember(lambda: setattr(ok_process, "create_shortcut", current))
    return os.path.splitext(os.path.basename(host_exe))[0]


# --------------------------------------------------------------------------
# 6. 覆盖层窗口类名
# --------------------------------------------------------------------------
def patch_overlay_class() -> str:
    import ok.ui.overlay.win32_gdi as overlay

    target = naming.get("overlay_class")
    if not target:
        return "no-name"
    original = getattr(overlay, "_window_class_name", "")
    if original == target:
        return "already"
    overlay._window_class_name = target
    _remember(lambda: setattr(overlay, "_window_class_name", original))
    return f"{original} -> {target}"


# --------------------------------------------------------------------------
# 7. 遥测（coco-ww 没有 analytics 配置，缺失就直接跳过）
# --------------------------------------------------------------------------
def patch_analytics() -> str:
    if not enabled("integrate.analytics", True):
        return "off"
    try:
        from ok.util.Analytics import Analytics
    except Exception:
        return "missing"

    if getattr(Analytics.__init__, "_sfw", False):
        return "already"
    original = Analytics.__init__

    def __init__(self, *args, **kwargs):
        self.report_url = None
        self.app_config = {}
        self.device_manager = None
        self.handler = None
        self._config = None
        self._user_properties = None
        self._fv = 1
        self.disabled = True

    __init__._sfw = True
    Analytics.__init__ = __init__
    Analytics.send_alive = lambda self, *a, **k: None
    _remember(lambda: setattr(Analytics, "__init__", original))
    return "disabled"


# --------------------------------------------------------------------------
# 8. 旧输入后端（Genshin / PyDirect）里的高风险调用
# --------------------------------------------------------------------------
def patch_legacy_input() -> str:
    from stealthfw import input_guard

    patched = []
    user32 = ctypes.windll.user32
    if not getattr(user32, "_sfw_block_input", False):
        original_block = user32.BlockInput
        user32.BlockInput = lambda enable: input_guard.block_input(bool(enable))
        user32._sfw_block_input = True
        _remember(lambda: setattr(user32, "BlockInput", original_block))
        patched.append("BlockInput")
    try:
        import ok.device.interaction_methods.genshin as genshin
        if not getattr(genshin.SendInput, "_sfw", False):
            original = genshin.SendInput

            def send_input(count, pointer, size, _original=original):
                try:
                    return input_guard.send_input_parts(count, pointer, size)
                except Exception:
                    return _original(count, pointer, size)

            send_input._sfw = True
            send_input._sfw_original = original
            genshin.SendInput = send_input
            _remember(lambda: setattr(genshin, "SendInput", original))
            patched.append("SendInput")
    except Exception as error:
        logger.debug("genshin backend not patched: %s", error)
    return ",".join(patched) or "nothing-to-patch"


# --------------------------------------------------------------------------
# 9. 采集节拍
# --------------------------------------------------------------------------
def patch_capture_jitter() -> str:
    if not enabled("integrate.capture_jitter", True):
        return "off"
    from ok.device.capture_methods.base import BaseCaptureMethod

    from stealthfw import capture_guard

    current = BaseCaptureMethod.get_frame
    if getattr(current, "_sfw", False):
        return "already"

    def get_frame(self, busy_wait=0):
        frame = current(self, busy_wait)
        capture_guard.tick()
        return frame

    get_frame._sfw = True
    get_frame._sfw_original = current
    BaseCaptureMethod.get_frame = get_frame
    _remember(lambda: setattr(BaseCaptureMethod, "get_frame", current))
    return "wrapped"


# --------------------------------------------------------------------------
# 10. 自身窗口巡检（替代修改 ok/__init__.py 的 show 钩子）
# --------------------------------------------------------------------------
_sweep_started = False


def install_window_sweep() -> str:
    global _sweep_started
    if _sweep_started:
        return "already"
    if not enabled("integrate.window_sweep", False):
        return "off"
    interval = float(setting("window.sweep_seconds", 5.0) or 5.0)
    _sweep_started = True

    def run():
        from stealthfw import win_guard
        # 前 20 秒密集扫描（Qt 会陆续创建主窗、托盘、覆盖层），之后降频
        for _ in range(40):
            try:
                win_guard.harden_own_windows()
            except Exception:
                logger.debug("window sweep failed", exc_info=True)
            threading.Event().wait(0.5)
        while True:
            threading.Event().wait(interval)
            try:
                win_guard.harden_own_windows()
            except Exception:
                logger.debug("window sweep failed", exc_info=True)

    thread = threading.Thread(target=run, name="window-sweep", daemon=True)
    thread.start()
    return f"every {interval}s"


def uninstall() -> None:
    """把本模块打上的补丁全部撤回（测试与诊断用）。"""
    while _restore:
        action = _restore.pop()
        try:
            action()
        except Exception:
            logger.debug("undo failed", exc_info=True)
    _steps.clear()
