"""命令行入口：``python -m stealthfw <命令>``。

命令
----
``prepare``    构建/修复影子运行时（``--force`` 重建链接）
``status``     打印配置、影子布局、自检摘要
``selfcheck``  逐项检测面自检（``--json``、``--out 文件``）
``verify``     预检门禁：有暴露项时退出码非 0（启动器用它做闸门）
``restore``    删掉影子运行时（拆 junction + 删目录），不动仓库里的文件

设计意图：应用目录里只留 ``stealth_main.py`` 一个入口文件，其余逻辑都在包里，
方便整包删除或替换。
"""

from __future__ import annotations

import json
import os
import sys


def _app_root() -> str:
    from stealthfw import app_dir
    return app_dir()


def cmd_prepare(argv: list[str]) -> int:
    from stealthfw import install, shadow

    root = _app_root()
    install(root)
    try:
        report = shadow.build(root, force="--force" in argv)
    except Exception as error:  # noqa: BLE001
        print(f"shadow build failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"report": report, **shadow.paths(root)}, indent=2))
    return 0


def cmd_status(argv: list[str]) -> int:
    from stealthfw import app_dir, install, load_settings, shadow, state

    root = app_dir()
    settings = load_settings(root)
    install(root)
    payload = {
        "version": state().results and None,
        "settings_file": os.path.join(root, "stealth.json"),
        "seed": settings.get("seed"),
        "shadow": shadow.paths(root),
        "shadow_ready": shadow.is_ready(root),
        "layers": [{"step": name, "ok": ok, "detail": detail}
                   for name, ok, detail in state().results],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_selfcheck(argv: list[str]) -> int:
    from stealthfw import selfcheck
    return selfcheck.main(argv)


def cmd_restore(argv: list[str]) -> int:
    from stealthfw import shadow

    print(shadow.remove(_app_root()))
    return 0


def cmd_verify(argv: list[str]) -> int:
    """启动器闸门：返回 0 表示无暴露面。"""
    from stealthfw import selfcheck
    args = [item for item in argv if item not in ("--json",)]
    data = selfcheck.collect()
    out = selfcheck.write_report(data, selfcheck.out_path(args), "--json" in argv)
    failures = data.get("failures") or []
    print(out)
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    command, rest = argv[0], argv[1:]
    table = {
        "prepare": cmd_prepare,
        "status": cmd_status,
        "selfcheck": cmd_selfcheck,
        "verify": cmd_verify,
        "restore": cmd_restore,
    }
    handler = table.get(command)
    if handler is None:
        print(f"unknown command: {command}\n", file=sys.stderr)
        print(__doc__, file=sys.stderr)
        return 2
    return handler(rest)
