"""I_Mortal bounded public directory fixtures; no transformer/build execution."""
import importlib.util,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('publish_tree',Path(__file__).with_name('publish_managed.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
    def test_depth_boundary_remains_usable(self):
        path=self.root
        for _ in range(m.content.MAX_PUBLISH_DEPTH-1):path=path/'d'
        path.mkdir(parents=True);(path/'public.txt').write_bytes(b'I_Mortal PUBLIC')
        self.assertEqual(len(m.snapshot(self.root)),1)
        self.assertEqual(m.content.audit_publish(self.root)['text_files_checked'],1)
    def test_deeper_tree_denied_by_both_paths(self):
        path=self.root
        for _ in range(m.content.MAX_PUBLISH_DEPTH+1):path=path/'d'
        path.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError,'PUBLISH_TOTAL_BOUNDS'):m.snapshot(self.root)
        with self.assertRaisesRegex(ValueError,'PUBLISH_BOUNDS_OR_LINK'):m.content.audit_publish(self.root)
    def test_directory_entries_count_towards_both_limits(self):
        directory=self.root/'public';directory.mkdir()
        def entries(path,pattern):return iter([directory]*(m.content.MAX_PUBLISH_ENTRIES+1))
        with patch.object(Path,'rglob',entries):
            with self.assertRaisesRegex(ValueError,'PUBLISH_TOTAL_BOUNDS'):m.snapshot(self.root)
            with self.assertRaisesRegex(ValueError,'PUBLISH_BOUNDS_OR_LINK'):m.content.audit_publish(self.root)
if __name__=='__main__':unittest.main()
