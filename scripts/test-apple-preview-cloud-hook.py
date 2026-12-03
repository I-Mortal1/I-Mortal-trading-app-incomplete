import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('hook', Path(__file__).with_name('write-apple-preview-cloud-hook.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class HookTests(unittest.TestCase):
    def test_unix_shebang_and_line_endings(self):
        raw = module.hook_bytes('a' * 64)
        self.assertTrue(raw.startswith(b'#!/bin/sh\n'))
        self.assertNotIn(b'\r', raw)
        self.assertEqual(raw.count(b'\n'), 4)
        self.assertIn(b'python3 -I -B', raw)
        self.assertIn(b'/check_preview_distribution.py" "$(dirname "$0")/.."\n', raw)

    def test_no_unpinned_shell_arguments(self):
        for value in ['a' * 63, 'a' * 64 + '\n', '$(id)', 'a' * 63 + ';']:
            with self.assertRaises(ValueError):
                module.hook_bytes(value)


if __name__ == '__main__':
    unittest.main()
