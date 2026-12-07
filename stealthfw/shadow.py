"""Shadow runtime.

The process name and image path are the two cheapest things for a kernel
anti-cheat to check and the two most expensive for a user-mode tool to fake:
the kernel records the image path at creation time and nothing in user mode can
rewrite it afterwards.  So the runtime is *launched* from a neutral location
instead of being disguised after the fact:

    %LOCALAPPDATA%\\<folder>\\<hex>\\<RandomName>.exe        <- pythonw.exe
    %LOCALAPPDATA%\\<folder>\\<hex>\\python3XX.dll          <- hard link
    %LOCALAPPDATA%\\<folder>\\<hex>\\Lib                    <- junction -> python\\Lib
    %LOCALAPPDATA%\\<folder>\\<hex>\\app                    <- junction -> 项目根目录
    %LOCALAPPDATA%\\<folder>\\<hex>\\<boot>.py              <- loader

Hard links and directory junctions cost no disk space, keep a single copy of the
runtime, and make ``sys.prefix``, ``sys.executable``, the PEB image path and the
working directory all resolve inside an unremarkable directory.

与 ok-ww 版的差别：coco-ww 的应用目录就是项目根目录，运行环境是根目录下的
``python\\``（只随发布包提供），也没有 PyAppify 的 app.json 与 PYAPPIFY_* 变量。
"""

from __future__ import annotations

import glob
import logging
import os
import shutil
import subprocess
import sys

from stealthfw import naming

logger = logging.getLogger("stealthfw.shadow")

_RUNTIME_PATTERNS = ("python*.dll", "vcruntime140*.dll", "vcruntime140_1.dll")
_JUNCTION_DIRS = ("Lib", "DLLs", "Scripts", "tcl")
_STATE_FILE = "stealth_shadow.txt"
_LAUNCH_FILE = "stealth_launch.cmd"


def _root_override() -> str:
    try:
        from stealthfw import setting
        value = setting("shadow.root")
    except Exception:
        value = None
    if isinstance(value, str) and value:
        return os.path.abspath(os.path.expandvars(value))
    return ""


def paths(app_dir: str | None = None) -> dict:
    app_dir = os.path.abspath(app_dir or os.getcwd())
    root = _root_override() or naming.get("shadow_dir")
    if not root:
        # 还没 install() 时也按 stealth.json 里的 seed 派生，否则 restore 会算错目录
        seed = None
        try:
            from stealthfw import load_settings
            seed = load_settings(app_dir).get("seed")
        except Exception:
            pass
        naming.install(seed)
        root = _root_override() or naming.get("shadow_dir")
    exe = os.path.join(root, naming.get("exe_name") or "RuntimeHost.exe")
    loader = os.path.join(root, naming.get("loader_name") or "boot.py")
    return {
        "app_dir": app_dir,
        "runtime_dir": _runtime_dir(app_dir),
        "root": root,
        "exe": exe,
        "loader": loader,
        "lib_link": os.path.join(root, "Lib"),
        "app_link": os.path.join(root, "app"),
        "state": os.path.join(app_dir, _STATE_FILE),
    }


def looks_like_runtime(runtime: str | None) -> bool:
    """目录像不像一份完整运行时：python.exe + Lib + 至少一个 python3XX.dll。"""
    if not runtime or not os.path.isdir(runtime):
        return False
    if not os.path.isdir(os.path.join(runtime, "Lib")):
        return False
    executable = os.path.join(runtime, "python.exe")
    if not os.path.isfile(executable) and not os.path.isfile(
            os.path.join(runtime, "pythonw.exe")):
        return False
    return bool(_runtime_dlls(runtime))


def _runtime_dir(app_dir: str | None = None) -> str:
    """运行环境目录。

    发布包：``<项目根>\\python``（自带解释器）；
    源码：解释器所在目录带 Lib 与 python3XX.dll 时也认（例如 python.org 安装版）；
    其余情况返回解释器目录，交给 :func:`looks_like_runtime` 判定为不可用。
    """
    candidates = []
    if app_dir:
        candidates.append(os.path.join(app_dir, "python"))
    candidates.append(os.path.dirname(sys.executable))
    origin = os.environ.get("STEALTH_ORIGIN_RUNTIME", "")
    if origin:
        candidates.append(origin)
    for candidate in candidates:
        if looks_like_runtime(candidate):
            return candidate
    return candidates[0] if app_dir else os.path.dirname(sys.executable)


def _runtime_dlls(runtime: str) -> list[str]:
    names = []
    for pattern in _RUNTIME_PATTERNS:
        for full in glob.glob(os.path.join(runtime, pattern)):
            name = os.path.basename(full)
            if name.lower().startswith("python3") or name.lower().startswith("python.dll"):
                names.append(name)
            elif name.lower().startswith("vcruntime"):
                names.append(name)
    return sorted(set(names))


def _same_file(left: str, right: str) -> bool:
    try:
        a, b = os.stat(left), os.stat(right)
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
    except OSError:
        return False


def _link_or_copy(source: str, target: str, force: bool = False) -> str:
    if os.path.exists(target):
        if _same_file(source, target):
            # Hard link already points at the runtime image.  It cannot be
            # replaced while that image is mapped (the build itself runs on it).
            return "exists"
        if not force:
            return "exists"
        try:
            os.unlink(target)
        except OSError:
            return "locked"
    try:
        os.link(source, target)
        return "hardlink"
    except OSError:
        try:
            shutil.copy2(source, target)
            return "copy"
        except OSError as error:
            raise OSError(f"cannot stage {os.path.basename(source)}: {error}") from error


def _junction(link: str, target: str, force: bool = False) -> str:
    if os.path.isdir(link):
        if not force:
            return "exists"
        try:
            os.rmdir(link)
        except OSError:
            return "busy"
    os.makedirs(os.path.dirname(link), exist_ok=True)
    # cmd.exe 按控制台代码页输出（中文系统是 GBK），不能让 subprocess 用 UTF-8 解码
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", link, target],
        capture_output=True, creationflags=0x08000000)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or b"").decode("mbcs", "replace").strip()
        raise OSError(f"mklink /J failed: {detail}")
    return "junction"


LOADER_TEMPLATE = '''"""Shadow runtime entry point (generated)."""

import os
import runpy
import sys

APP_DIR = {app_dir!r}


def main():
    os.makedirs(APP_DIR, exist_ok=True)
    sys.path.insert(0, APP_DIR)
    if os.path.normcase(os.getcwd()) != os.path.normcase(APP_DIR):
        try:
            os.chdir(APP_DIR)
        except OSError:
            pass
    # 入口是 stealthfw 自己的 stealth_main.py，不是应用的 main.py：
    # ok 框架保持原样，隐蔽化完全由本包提供。
    target = os.path.join(APP_DIR, "stealth_main.py")
    sys.argv[0] = target
    runpy.run_path(target, run_name="__main__")


if __name__ == "__main__":
    main()
'''


def build(app_dir: str | None = None, force: bool = False) -> dict:
    """Create or refresh the shadow runtime.  Returns the layout dict."""
    layout = paths(app_dir)
    runtime = layout["runtime_dir"]
    if not looks_like_runtime(runtime):
        raise OSError(f"runtime directory not found: {runtime}")
    os.makedirs(layout["root"], exist_ok=True)

    report = {}
    # pythonw.exe keeps the app console-less, exactly like the shipped launcher.
    console_free = os.path.join(runtime, "pythonw.exe")
    console = os.path.join(runtime, "python.exe")
    source_exe = console_free if os.path.isfile(console_free) else console
    if not os.path.isfile(source_exe):
        raise OSError("no python executable in the runtime directory")
    report["exe"] = _link_or_copy(source_exe, layout["exe"], force)
    for name in _runtime_dlls(runtime):
        source = os.path.join(runtime, name)
        if os.path.isfile(source):
            report[name] = _link_or_copy(source, os.path.join(layout["root"], name), force)
    report["Lib"] = _junction(layout["lib_link"], os.path.join(runtime, "Lib"), force)
    # Extension modules (_ctypes, _socket, ...) live in DLLs, and Python only
    # puts "<prefix>\\DLLs" on sys.path when it exists - so it has to exist in
    # the shadow too.  Scripts/tcl are linked for the same reason: a console script
    # or tkinter import must keep working.
    for extra in _JUNCTION_DIRS[1:]:
        source_dir = os.path.join(runtime, extra)
        if os.path.isdir(source_dir):
            report[extra] = _junction(os.path.join(layout["root"], extra), source_dir, force)
    report["app"] = _junction(layout["app_link"], layout["app_dir"], force)

    with open(layout["loader"], "w", encoding="utf-8") as handle:
        handle.write(LOADER_TEMPLATE.format(app_dir=layout["app_dir"]))
    report["loader"] = "written"
    _write_state(layout)
    return report


def _write_state(layout: dict) -> None:
    """生成诊断用状态文件 + 可直接双击的启动器。

    ``stealth_shadow.txt``：三行明文（宿主 exe / 加载器 / 应用目录），供工具与自检读取。
    ``stealth_launch.cmd``：``run.ps1`` 和自己双击都用它启动——批处理里不出现安装路径。
    coco-ww 不走 PyAppify 启动器，所以只清理会泄漏虚拟环境/运行环境的变量。
    """
    try:
        with open(layout["state"], "w", encoding="utf-8", newline="\n") as handle:
            handle.write(layout["exe"] + "\n")
            handle.write(layout["loader"] + "\n")
            handle.write(layout["app_link"] + "\n")
    except OSError as error:
        logger.debug("cannot write %s: %s", layout["state"], error)

    launcher = os.path.join(layout["app_dir"], _LAUNCH_FILE)
    script = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        'set "PYTHONHOME="\r\n'
        'set "PYTHONPATH="\r\n'
        'set "PYTHONSTARTUP="\r\n'
        'set "PYTHONUSERBASE="\r\n'
        'set "PYTHONEXECUTABLE="\r\n'
        'set "VIRTUAL_ENV="\r\n'
        'set "CONDA_PREFIX="\r\n'
        'set "CONDA_DEFAULT_ENV="\r\n'
        'set "PYTHONIOENCODING=utf-8"\r\n'
        'set "PYTHONUNBUFFERED=1"\r\n'
        'set "PYTHONNOUSERSITE=1"\r\n'
        f'cd /d "{layout["app_link"]}"\r\n'
        f'start "" "{layout["exe"]}" "{layout["loader"]}" %*\r\n'
    )
    try:
        with open(launcher, "w", encoding="utf-8", newline="") as handle:
            handle.write(script)
    except OSError as error:
        logger.debug("cannot write %s: %s", launcher, error)


def is_ready(app_dir: str | None = None) -> bool:
    try:
        layout = paths(app_dir)
    except Exception:
        return False
    return (os.path.isfile(layout["exe"]) and os.path.isfile(layout["loader"])
            and os.path.isdir(layout["lib_link"]) and os.path.isdir(layout["app_link"])
            and os.path.isdir(os.path.join(layout["root"], "DLLs")))


def launch(app_dir: str | None = None, extra_args: list[str] | None = None) -> list[str]:
    layout = paths(app_dir)
    return [layout["exe"], layout["loader"], *(extra_args or [])]


def state_lines(app_dir: str | None = None) -> list[str]:
    layout = paths(app_dir)
    return [layout["exe"], layout["loader"], layout["app_link"]]


def remove(app_dir: str | None = None) -> str:
    """删掉影子运行时（先拆 junction，再删目录）。返回摘要。"""
    layout = paths(app_dir)
    removed = []
    for link in (layout["app_link"], layout["lib_link"],
                 *(os.path.join(layout["root"], name) for name in _JUNCTION_DIRS[1:])):
        if os.path.isdir(link):
            try:
                os.rmdir(link)  # junction 本身不是真实目录，rmdir 不会删目标
                removed.append(os.path.basename(link))
            except OSError:
                pass
    state = layout["state"]
    for name in (state, os.path.join(layout["app_dir"], _LAUNCH_FILE)):
        if os.path.isfile(name):
            try:
                os.unlink(name)
                removed.append(os.path.basename(name))
            except OSError:
                pass
    root = layout["root"]
    if os.path.isdir(root):
        try:
            shutil.rmtree(root)
            removed.append(root)
        except OSError as error:
            return f"removed {', '.join(removed)}; root busy: {error}"
    return f"removed {', '.join(removed)}" if removed else "nothing to remove"
