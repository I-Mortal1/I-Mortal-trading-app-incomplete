"""I_Mortal public dependency tests; never execute a binary/subprocess."""
from pathlib import Path
from unittest.mock import patch
import hashlib,importlib.util,os,struct,tempfile,unittest

spec=importlib.util.spec_from_file_location('I_Mortal_dependency_test',Path(__file__).with_name('operator_sandbox_dependency.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='imortal-host-v2-');self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve();self.path=self.base/'I_Mortal-bwrap'
        public=bytearray(80);public[:7]=b'\x7fELF\x02\x01\x01';struct.pack_into('<HHI',public,16,3,62,1)
        self.public=bytes(public);self.digest=hashlib.sha256(public).hexdigest();self.policy=m.policy()
        for context in (patch.object(m,'policy',return_value=self.policy),patch.object(self.policy,'_reviewed_bytes',return_value=self.public),patch.object(self.policy,'REVIEWED_SANDBOX_SHA256',self.digest)):
            context.start();self.addCleanup(context.stop)
        self.addCleanup(lambda:self.path.chmod(0o644) if self.path.is_file() else None)

    def test_positive_copy_has_exact_readonly_bytes(self):
        self.assertEqual(m.stage(self.base),str(self.path));self.assertEqual(self.path.read_bytes(),self.public)
        self.assertFalse(self.path.stat().st_mode&0o222)

    def test_valid_existing_candidate_is_idempotent(self):
        m.stage(self.base);before=self.path.stat();m.stage(self.base)
        self.assertEqual(self.path.stat().st_mtime_ns,before.st_mtime_ns)

    def test_wrong_existing_candidate_is_not_replaced(self):
        self.path.write_bytes(b'public-invalid');self.path.chmod(0o444)
        with self.assertRaises(ValueError):m.stage(self.base)
        self.assertEqual(self.path.read_bytes(),b'public-invalid')

    def test_writable_existing_candidate_denies(self):
        self.path.write_bytes(self.public)
        with self.assertRaises(ValueError):m.stage(self.base)

    def test_directory_candidate_denies(self):
        self.path.mkdir()
        with self.assertRaises(ValueError):m.stage(self.base)

    def test_relative_directory_denies(self):
        with self.assertRaises(ValueError):m.stage(Path('imortal-host-v2-relative'))

    def test_wrong_prefix_denies_before_read(self):
        other=self.base/'unrelated';other.mkdir()
        with self.assertRaises(ValueError):m.stage(other)
        self.policy._reviewed_bytes.assert_not_called()

    def test_missing_directory_denies(self):
        with self.assertRaises(FileNotFoundError):m.stage(self.base/'missing')

    def test_non_elf_copy_is_not_accepted(self):
        with patch.object(self.policy,'_reviewed_bytes',return_value=b'public-invalid'*8):
            with self.assertRaises(ValueError):m.stage(self.base)

    def test_copy_interruption_leaves_unaccepted_candidate(self):
        with patch.object(m.os,'write',return_value=0):
            with self.assertRaises(ValueError):m.stage(self.base)
        self.assertTrue(self.path.exists())
        with self.assertRaises(ValueError):m.stage(self.base)

    def test_all_reviewed_layout_prefixes(self):
        for prefix in m.PREFIXES:
            with tempfile.TemporaryDirectory(prefix=prefix) as directory:
                base=Path(directory).resolve();path=base/'I_Mortal-bwrap'
                try:self.assertEqual(m.stage(base),str(path))
                finally:
                    if path.exists():path.chmod(0o644)

    def test_preflight_fails_closed_before_output(self):
        with patch.object(self.policy,'reviewed_sandbox_digest',side_effect=ValueError('PUBLIC_DEPENDENCY_DENIED')):
            with self.assertRaises(ValueError):m.preflight()
        self.assertFalse(self.path.exists())

if __name__=='__main__':unittest.main()
