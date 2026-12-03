import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from native_test_process import run_suite


@unittest.skipUnless(os.name=='posix','Linux synthetic runner')
class Tests(unittest.TestCase):
    def test_child_files_are_private_without_changing_parent_mask(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);created=root/'synthetic-state'
            def child(command,**kwargs):
                return subprocess.run([sys.executable,'-I','-c',
                    'from pathlib import Path;Path("synthetic-state").write_bytes(b"synthetic")'],**kwargs)
            previous=os.umask(0o022)
            try:
                with (root/'log').open('w') as log:
                    result=run_suite(root,'IMortal.NativeSessionStorage.Tests',log,run=child)
                current=os.umask(0o022)
                self.assertEqual(current,0o022)
                self.assertEqual(result.returncode,0)
                self.assertEqual(created.stat().st_mode&0o777,0o600)
            finally:os.umask(previous)

    def test_failure_return_is_not_converted_to_success(self):
        def child(command,**kwargs):
            return subprocess.run([sys.executable,'-I','-c','raise SystemExit(9)'],**kwargs)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            with (root/'log').open('w') as log:
                result=run_suite(root,'IMortal.NativeSessionStorage.Tests',log,run=child)
            self.assertEqual(result.returncode,9)

    def test_unreviewed_suite_cannot_launch(self):
        def denied(*args,**kwargs):self.fail('Unreviewed process launched')
        with self.assertRaises(ValueError):run_suite(Path('/tmp'),'other',None,run=denied)
