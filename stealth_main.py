"""stealthfw 的伪装启动入口（新增文件，main.py 保持原样）。

职责只有三件事，全部在 ok 之外完成：

1. ``stealthfw.install()`` —— 进程身份、窗口、输入、日志、采集等层就位；
2. ``from config import config`` + ``stealthfw.configure(config)`` —— 用配置注入
   换上伪装输入后端、中性标题、采集顺序，**不改 config.py 一行**；
3. ``OK(config).start()`` —— 交给原版框架跑，任务逻辑原封不动。

想回到不伪装的原版：直接双击 ``启动 coco-ww.bat``（它跑 ``main.py``），
本文件与 ``stealthfw`` 目录都可以留着。彻底删掉它们也不会影响原版启动。
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main() -> None:
    if HERE not in sys.path:
        sys.path.insert(0, HERE)

    from stealthfw import configure, install

    install(HERE)

    from config import config as app_config

    configure(app_config)

    from ok import OK

    OK(app_config).start()


if __name__ == "__main__":
    main()
