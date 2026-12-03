"""I_Mortal assembler/namespace layout contract; no image build or launch."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import Mock
from types import SimpleNamespace
import stat

ROOT=Path(__file__).resolve().parents[2]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
builder=load('I_Mortal_node_layout_builder',Path(__file__).with_name('build_node_receiver_runtime.py'))
namespace=load('I_Mortal_node_layout_namespace',ROOT/'components/analysis-worker-containment/namespace_policy.py')


class Tests(unittest.TestCase):
    def setUp(self):
        self.base=Path(tempfile.mkdtemp(prefix='I_Mortal-analysis-')).resolve()
        self.parent=self.base.parent
        self.addCleanup(self.cleanup)
        self.root=self.base/'image/roots/node';self.root.mkdir(parents=True)
        self.fixture=self.base/'fixture';self.fixture.mkdir()
        # Directories derived from the four fixed classes of actual image files.
        for name in ('usr/bin/node','lib/x86_64-linux-gnu/libc.so.6',
                     'lib64/ld-linux-x86-64.so.2','opt/imortal-receiver/service.mjs'):
            (self.root/name).parent.mkdir(parents=True,exist_ok=True)
        for name in builder.EMPTY_DIRS:(self.root/name).mkdir(exist_ok=True)
    def cleanup(self):
        assert self.base.resolve()==self.base and self.base.parent==self.parent
        assert self.base.name.startswith('I_Mortal-analysis-')
        shutil.rmtree(self.base)
    def test_no_network_image_satisfies_existing_strict_namespace_layout(self):
        root,fixture=namespace._layout(self.root,self.fixture)
        self.assertEqual((root,fixture),(self.root,self.fixture))
        self.assertEqual(list((root/'etc').iterdir()),[])
    def test_missing_image_etc_still_denies_instead_of_using_host_directory(self):
        (self.root/'etc').rmdir()
        with self.assertRaises((ValueError,FileNotFoundError)):namespace._layout(self.root,self.fixture)
    def test_tree_rejects_writable_root_before_traversal(self):
        self.assert_root_rejected(stat.S_IFDIR|0o755)
    def test_tree_rejects_symlink_root_before_traversal(self):
        self.assert_root_rejected(stat.S_IFLNK|0o555)
    def test_tree_rejects_regular_file_root_before_traversal(self):
        self.assert_root_rejected(stat.S_IFREG|0o555)
    def assert_root_rejected(self,mode):
        root=Mock();root.lstat.return_value=SimpleNamespace(st_mode=mode)
        with self.assertRaisesRegex(ValueError,'NODE_RUNTIME_ROOT_MODE_MISMATCH'):
            builder.tree(root,{})
        root.rglob.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
