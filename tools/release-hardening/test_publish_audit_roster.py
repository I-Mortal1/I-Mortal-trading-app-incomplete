"""I_Mortal public audit mutation fixtures; no builds, keys or transformers."""
import importlib.util,stat,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('roster_review',Path(__file__).with_name('dotnet_release_inputs.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()
        self.path=self.root/'public.txt';self.path.write_bytes(b'I_Mortal PUBLIC')
    def test_changed_file_or_roster_denied_after_scan(self):
        for kind in ('content','addition','removal','directory'):
            original=m.material.assert_public_content;calls=[]
            def scan(name,data):
                original(name,data)
                if not calls:
                    calls.append(1)
                    if kind=='content':self.path.write_bytes(b'I_Mortal PUBLIC changed')
                    elif kind=='addition':(self.root/'late.dll').write_bytes(b'I_Mortal PUBLIC')
                    elif kind=='removal':self.path.unlink()
                    else:(self.root/'late-directory').mkdir()
            try:
                with self.subTest(kind=kind),patch.object(m.material,'assert_public_content',side_effect=scan):
                    with self.assertRaisesRegex(ValueError,'PUBLISH_(?:TREE|ROOT)_CHANGED_DURING_AUDIT'):m.audit_publish(self.root)
            finally:
                self.path.write_bytes(b'I_Mortal PUBLIC')
                (self.root/'late.dll').unlink(missing_ok=True)
                directory=self.root/'late-directory'
                if directory.exists():directory.rmdir()
    def test_unreadable_subdirectory_fails_instead_of_reporting_partial_tree(self):
        hidden = self.root / 'unreadable'
        hidden.mkdir()
        original = m.os.scandir

        def scandir(path):
            if Path(path) == hidden:
                raise PermissionError('public fixture enumeration denial')
            return original(path)

        with patch.object(m.os, 'scandir', side_effect=scandir):
            with patch.object(m, 'read_regular') as read, self.assertRaises(PermissionError):
                m.audit_publish(self.root)
            read.assert_not_called()

    def test_descent_rechecks_directory_before_enumerating(self):
        directory = self.root / 'public-directory'
        directory.mkdir()
        walker = m._publish_entries(self.root)
        while next(walker) != directory:
            pass
        original = Path.lstat

        def lstat(path):
            if path == directory:
                return SimpleNamespace(st_mode=stat.S_IFLNK)
            return original(path)

        try:
            with patch.object(Path, 'lstat', lstat), patch.object(m.os, 'scandir') as scan:
                with self.assertRaisesRegex(ValueError, '^PUBLISH_BOUNDS_OR_LINK$'):
                    next(walker)
                scan.assert_not_called()
        finally:
            walker.close()

    def test_replaced_root_with_same_roster_is_denied(self):
        publish = self.root / 'publish'
        publish.mkdir()
        (publish / 'public.txt').write_bytes(b'I_Mortal PUBLIC')
        original = m.material.assert_public_content

        def scan(name, data):
            original(name, data)
            prior = self.root / 'prior'
            publish.rename(prior)
            publish.mkdir()
            (prior / 'public.txt').rename(publish / 'public.txt')

        with patch.object(m.material, 'assert_public_content', side_effect=scan):
            with self.assertRaisesRegex(ValueError, '^PUBLISH_ROOT_CHANGED_DURING_AUDIT$'):
                m.audit_publish(publish)

    def test_stable_tree_keeps_explicit_binary_coverage_limit(self):
        (self.root/'public.dll').write_bytes(b'I_Mortal PUBLIC')
        result=m.audit_publish(self.root)
        self.assertEqual(result['text_files_checked'],1)
        self.assertEqual(result['binary_or_other_files_not_content_scanned'],1)
        self.assertFalse(result['production_ready'])
if __name__=='__main__':unittest.main()
