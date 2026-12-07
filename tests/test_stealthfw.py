"""伪装框架 (stealthfw) 的单测: 布局、命名、产品标记、配置注入、影子路径与清理。

不依赖真实游戏窗口，也不启动 OK；涉及 ok 框架的补丁用例在缺少依赖时自动跳过。

在 coco-ww 根目录跑:  python\\python.exe -X utf8 tests\\test_stealthfw.py
"""
import os
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import stealthfw  # noqa: E402
from stealthfw import artifact_guard, identity, naming, selfcheck, shadow, win_guard  # noqa: E402


def _adapters_available():
    try:
        import psutil  # noqa: F401
        import win32gui  # noqa: F401
        import ok.util.window  # noqa: F401
        import ok.util.process  # noqa: F401
        import ok.ui.overlay.win32_gdi  # noqa: F401
        import ok.device.capture_methods.base  # noqa: F401
        import ok.device.interaction_methods.genshin  # noqa: F401
        return True
    except Exception:
        return False


class StealthTestCase(unittest.TestCase):
    """保存/恢复 stealthfw 的全局状态，避免测试互相影响。"""

    def setUp(self):
        self._saved_state = (
            stealthfw.state().installed,
            stealthfw.state().enabled,
            dict(stealthfw.state().settings),
            dict(naming.all_names()),
        )

    def tearDown(self):
        installed, enabled, settings, names = self._saved_state
        state = stealthfw.state()
        state.installed = installed
        state.enabled = enabled
        state.settings = settings
        naming._state.clear()
        naming._state.update(names)
        for module in ("stealthfw.backends",):
            sys.modules.pop(module, None)


class TestLayout(StealthTestCase):

    def test_app_dir_is_project_root(self):
        self.assertEqual(os.path.abspath(stealthfw.app_dir()), ROOT)

    def test_entry_files_exist(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, 'stealth_main.py')))
        self.assertTrue(os.path.isfile(os.path.join(ROOT, 'stealth', 'run.ps1')))
        self.assertTrue(os.path.isfile(os.path.join(ROOT, '伪装启动.cmd')))

    def test_startup_scripts_untouched(self):
        """原版入口必须还在，伪装入口只是新增。"""
        self.assertTrue(os.path.isfile(os.path.join(ROOT, 'main.py')))
        self.assertTrue(os.path.isfile(os.path.join(ROOT, '启动 coco-ww.bat')))


class TestNaming(StealthTestCase):

    def test_same_seed_same_names(self):
        first = naming.install('deadbeef' * 4)
        second = naming.install('deadbeef' * 4)
        self.assertEqual(first, second)

    def test_different_seed_rotates_names(self):
        first = naming.install('00000000' * 4)
        second = naming.install('11111111' * 4)
        self.assertNotEqual(first['shadow_dir'], second['shadow_dir'])

    def test_names_are_neutral(self):
        names = naming.install('feedface' * 4)
        for key in ('exe_name', 'loader_name', 'gui_title', 'log_basename', 'overlay_class'):
            text = str(names[key]).lower()
            self.assertNotIn('coco', text)
            self.assertNotIn('ok-ww', text)
            self.assertNotIn('ok_ww', text)

    def test_thread_name_is_neutral(self):
        naming.install('feedface' * 4)
        name = naming.thread_name('ok-script worker')
        self.assertNotIn('ok', name)
        self.assertRegex(name, r'^[A-Za-z]+-[0-9a-f]{3}$')


class TestMarkers(StealthTestCase):

    def test_product_markers_cover_coco(self):
        for table in (identity._APP_MARKERS, win_guard._PRODUCT_MARKERS,
                      artifact_guard._SANITIZE_MARKERS, selfcheck.MARKERS):
            self.assertIn('coco-ww', table)

    def test_selfcheck_detects_product_name(self):
        self.assertTrue(selfcheck._hits('E:\\coco-ww\\logs\\ok-script.log'))
        self.assertFalse(selfcheck._hits('E:\\neutral\\place'))

    def test_log_sanitizer_removes_product_name(self):
        stealthfw.state().settings = {'artifacts': {'sanitize_logs': True}}
        text = artifact_guard.sanitize('coco-ww init at E:\\coco-ww\\app, ok-script ok')
        self.assertNotIn('coco-ww', text)
        self.assertNotIn('ok-script', text)


class TestConfigure(StealthTestCase):

    def setUp(self):
        super().setUp()
        naming.install('feedface' * 4)
        stealthfw.state().enabled = True
        stealthfw.state().settings = {}

    def _fake_backends(self):
        module = types.ModuleType('stealthfw.backends')

        class PostMessage:
            name = 'Stealth'

        module.PostMessage = PostMessage
        sys.modules['stealthfw.backends'] = module
        return PostMessage

    def test_keeps_custom_interactions(self):
        fake = self._fake_backends()
        SendInput = type('SendInput', (), {})
        Pynput = type('Pynput', (), {})
        config = {
            'windows': {
                'interaction': ['PostMessage', SendInput, Pynput],
                'capture_method': ['BitBlt_RenderFull', 'WGC'],
            },
            'gui_title': 'coco-ww',
        }
        stealthfw.state().enabled = True
        stealthfw.state().settings = {}
        stealthfw.configure(config)
        interactions = config['windows']['interaction']
        self.assertIs(interactions[0], fake)
        self.assertIs(interactions[1], SendInput)
        self.assertIs(interactions[2], Pynput)
        self.assertEqual(config['windows']['capture_method'][0], 'WGC')
        self.assertNotEqual(config['gui_title'], 'coco-ww')

    def test_gui_title_uses_confirmed_title(self):
        self._fake_backends()
        config = {'windows': {'interaction': ['PostMessage']}, 'gui_title': 'coco-ww'}
        stealthfw.state().enabled = True
        stealthfw.state().settings = {'window': {'title': 'Notes'}}
        stealthfw.configure(config)
        self.assertEqual(config['gui_title'], 'Notes')

    def test_disabled_leaves_config_alone(self):
        config = {'windows': {'interaction': ['PostMessage']}, 'gui_title': 'coco-ww'}
        stealthfw.state().enabled = False
        stealthfw.configure(config)
        self.assertEqual(config['windows']['interaction'], ['PostMessage'])
        self.assertEqual(config['gui_title'], 'coco-ww')


class TestShadow(StealthTestCase):

    def setUp(self):
        super().setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.app = self.temp.name
        os.makedirs(os.path.join(self.app, 'python', 'Lib'))
        for name in ('python.exe', 'python315.dll', 'python3.dll', 'vcruntime140.dll'):
            with open(os.path.join(self.app, 'python', name), 'wb'):
                pass

    def tearDown(self):
        self.temp.cleanup()
        super().tearDown()

    def test_runtime_detection(self):
        runtime = os.path.join(self.app, 'python')
        self.assertTrue(shadow.looks_like_runtime(runtime))
        names = shadow._runtime_dlls(runtime)
        self.assertIn('python315.dll', names)
        self.assertIn('python3.dll', names)
        self.assertIn('vcruntime140.dll', names)
        self.assertNotIn('python.exe', names)

    def test_missing_runtime_degrades(self):
        empty = os.path.join(self.app, 'nothing')
        os.makedirs(empty)
        self.assertFalse(shadow.looks_like_runtime(empty))
        self.assertFalse(shadow.looks_like_runtime(None))

    def test_paths_use_python_dir_and_app_root(self):
        shadow_root = os.path.join(self.app, 'shadow')
        stealthfw.state().settings = {'shadow': {'root': shadow_root}}
        layout = shadow.paths(self.app)
        self.assertEqual(layout['runtime_dir'], os.path.join(self.app, 'python'))
        self.assertEqual(layout['app_dir'], self.app)
        self.assertTrue(layout['state'].startswith(self.app))
        self.assertTrue(layout['exe'].startswith(shadow_root))

    def test_remove_cleans_state_and_launcher(self):
        shadow_root = os.path.join(self.app, 'shadow')
        os.makedirs(shadow_root)
        stealthfw.state().settings = {'shadow': {'root': shadow_root}}
        layout = shadow.paths(self.app)
        open(layout['state'], 'w').close()
        open(os.path.join(self.app, 'stealth_launch.cmd'), 'w').close()
        shadow.remove(self.app)
        self.assertFalse(os.path.exists(layout['state']))
        self.assertFalse(os.path.exists(os.path.join(self.app, 'stealth_launch.cmd')))
        self.assertFalse(os.path.exists(shadow_root))


@unittest.skipUnless(_adapters_available(), 'pywin32/psutil/ok 依赖未安装，跳过适配器用例')
class TestAdapters(StealthTestCase):

    def setUp(self):
        super().setUp()
        stealthfw.state().enabled = True
        stealthfw.state().settings = {}
        naming.install('feedface' * 4)
        from stealthfw import adapters
        self.adapters = adapters

    def tearDown(self):
        self.adapters.uninstall()
        super().tearDown()

    def test_window_probe_signature_matches_coco_ww(self):
        detail = self.adapters.patch_window_probe()
        self.assertEqual(detail, 'limited-access')
        import ok.util.window as window
        self.assertEqual(window.get_exe_by_hwnd.__code__.co_argcount, 1)
        self.assertEqual(self.adapters.patch_window_probe(), 'already')

    def test_logger_uses_neutral_name(self):
        detail = self.adapters.patch_logger()
        self.assertIn(naming.get('log_basename'), detail)
        import ok.util.logger as ok_logger
        self.assertTrue(getattr(ok_logger.config_logger, '_sfw', False))

    def test_post_message_patch_round_trip(self):
        import win32gui
        original = win32gui.PostMessage
        self.adapters.patch_post_message()
        self.assertIsNot(win32gui.PostMessage, original)
        self.adapters.uninstall()
        self.assertIs(win32gui.PostMessage, original)


class TestSelfcheckCollect(StealthTestCase):

    def test_report_shape(self):
        stealthfw.state().installed = True
        stealthfw.state().settings = {'shadow': {'root': os.path.join(tempfile.gettempdir(), 'sfw-none')}}
        naming.install('feedface' * 4)
        data = selfcheck.collect()
        names = [check['name'] for check in data['checks']]
        for expected in ('image_path', 'command_line', 'working_directory', 'module_list',
                         'logger_scrub', 'shadow_ready', 'stealth_installed'):
            self.assertIn(expected, names)
        self.assertIn('failures', data)
        text = selfcheck.format_text(data)
        self.assertIn('surface(s) still exposed', text)


if __name__ == '__main__':
    unittest.main()
