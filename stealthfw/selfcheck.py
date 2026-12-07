"""检测面自检。

在影子运行时里跑，看到的正好是扫描器能看到的东西：

    <影子宿主> -m stealthfw selfcheck            # 人类可读
    <影子宿主> -m stealthfw selfcheck --json     # 机器可读
    <影子宿主> -m stealthfw selfcheck --out r.json
    <影子宿主> -m stealthfw selfcheck --no-install   # 加固前基线

``--out`` 存在的原因：影子宿主是 GUI 子系统程序，启动器抓不到它的 stdout，
所以报告另外落一份文件。
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys

MARKERS = ("coco-ww", "coco_ww", "ok-ww", "ok_ww", "ok-wuthering-waves", "ok-script",
           "ok-script.com", "pyappify")
_PYTHON_MODULE = re.compile(r"^python\d*\.dll$", re.IGNORECASE)


def _hits(text: str) -> list[str]:
    lowered = (text or "").lower()
    return [marker for marker in MARKERS if marker in lowered]


def collect() -> dict:
    from stealthfw import native, naming, proc_guard, setting, shadow, state

    data: dict = {"checks": []}

    def add(name, ok, detail):
        data["checks"].append({"name": name, "ok": bool(ok), "detail": str(detail)})

    pid = os.getpid()
    exe = sys.executable
    cmdline = native.command_line() if native.IS_WINDOWS else ""
    cwd = native.current_directory() if native.IS_WINDOWS else os.getcwd()

    # 只看"值"：变量名里有产品名不算泄漏，值里带安装路径才算
    env_hits = []
    if native.IS_WINDOWS:
        try:
            for _offset, name, value in native.environment_entries():
                matched = _hits(value)
                if matched:
                    env_hits.append(f"{name}~{matched[0]}")
        except Exception as error:
            env_hits = [f"read-failed:{type(error).__name__}"]

    modules = []
    if native.IS_WINDOWS:
        try:
            modules = [base for base, _full, _entry in native.iter_modules()]
        except Exception:
            modules = []
    exposed_modules = [name for name in modules if _PYTHON_MODULE.match(name or "")]

    root = naming.get("shadow_dir") or ""
    from_shadow = bool(root) and exe.lower().startswith(root.lower())

    add("pid", True, pid)
    add("image_path", not _hits(exe), exe)
    add("command_line", not _hits(cmdline), cmdline)
    add("working_directory", not _hits(cwd), cwd)
    add("environment", not env_hits, ",".join(env_hits) or "clean")
    add("module_list", not exposed_modules,
        f"{len(modules)} modules" + (f", exposed={','.join(exposed_modules)}"
                                     if exposed_modules else ""))
    add("shadow_runtime", from_shadow or not setting("shadow.enabled", True),
        root or "not configured")
    add("logger_scrub", bool(getattr(logging.LogRecord.getMessage, "_sfw", False)),
        "record-level sanitizer")
    ace = proc_guard.ace_processes() if native.IS_WINDOWS else []
    add("anti_cheat_present", True, ",".join(ace) or "absent")
    add("elevated", proc_guard.is_elevated() if native.IS_WINDOWS else False,
        "admin token required for input")
    try:
        from stealthfw import app_dir
        ready = shadow.is_ready(app_dir())
    except Exception:
        ready = False
    add("shadow_ready", ready, root or "not configured")
    add("stealth_installed", state().installed,
        "; ".join(f"{n}:{d}" for n, ok, d in state().results if d)[:500])
    data["failures"] = [check for check in data["checks"] if not check["ok"]]
    return data


def format_text(data: dict) -> str:
    lines = []
    for check in data["checks"]:
        flag = "ok  " if check["ok"] else "FAIL"
        lines.append(f"[{flag}] {check['name']:<20} {check['detail']}")
    lines.append("")
    lines.append(f"{len(data.get('failures') or [])} surface(s) still exposed")
    return "\n".join(lines)


def write_report(data: dict, out_file: str | None, as_json: bool) -> str:
    text = json.dumps(data, indent=2, ensure_ascii=False) if as_json else format_text(data)
    if out_file:
        try:
            with open(out_file, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError:
            pass
    return text


def out_path(argv: list[str]):
    for index, item in enumerate(argv):
        if item == "--out" and index + 1 < len(argv):
            return argv[index + 1]
        if item.startswith("--out="):
            return item.split("=", 1)[1]
    return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--no-install" not in argv:
        from stealthfw import install
        install()
    data = collect()
    print(write_report(data, out_path(argv), "--json" in argv))
    return 1 if data["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
