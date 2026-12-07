"""Stealth 输入后端。

继承 ok 的 ``PostMessageInteraction``，所以：

* 任务里 ``isinstance(interaction, PostMessageInteraction)`` 的判断全部照旧成立；
* 行为契约（``click/send_key/swipe/scroll/move``）完全一致，任务代码不需要任何改动；
* 相对原版只多两件事：消息走 :mod:`stealthfw.input_guard`（私有 syscall 存根 +
  按键抖动），以及在前台状态没变时不重复发 ``WM_ACTIVATE``。

类名故意保持 ``PostMessage``：``DeviceManager`` 用类 ``__name__`` 匹配保存过的
交互方式、也用它在设置界面显示选项名，改名会让老配置失效、界面出现生词。
注册方式仍是"往 config 的 interaction 列表里塞类对象"（见 :func:`stealthfw.configure`）。
"""

from ok.device.capture_methods.base import BaseCaptureMethod
from ok.device.interaction_methods.post_message import PostMessageInteraction as _Original
from stealthfw import input_guard, setting
from ok.util.logger import Logger

logger = Logger.get_logger(__name__)


class PostMessage(_Original):
    """与框架 ``PostMessageInteraction`` 同名同契约，只是 post 走 syscall 直发。"""

    name = "Stealth"

    def __init__(self, capture: BaseCaptureMethod, hwnd_window):
        super().__init__(capture, hwnd_window)
        logger.info(f'stealth backend ready direct_syscall={setting("input.direct_syscall", True)}')

    def post(self, message, wParam=0, lParam=0, hwnd=None):
        target = self.hwnd if hwnd is None else hwnd
        try:
            if input_guard.post_message(target, message, wParam, lParam):
                return
        except Exception as error:
            logger.debug(f'stealth post failed, using export: {error}')
        super().post(message, wParam, lParam, hwnd=hwnd)

    def try_activate(self, force=False):
        if not setting("input.activate_before_input", True):
            # 不重复激活：后台窗口被外部进程按固定节奏激活本身就是特征
            return
        super().try_activate(force)
