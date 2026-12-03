"""I_Mortal injected reparse metadata with public files; no native junction test."""
import importlib.util,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('reparse_review',Path(__file__).with_name('publish_managed.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()
    def test_file_and_directory_reparse_denied_before_content_open(self):
        original=Path.lstat
        for directory in (False,True):
            path=self.root/'public'
            if directory:path.mkdir()
            else:path.write_bytes(b'I_Mortal PUBLIC')
            def lstat(item,*args,**kwargs):
                info=original(item,*args,**kwargs)
                if item!=path:return info
                values={name:getattr(info,name) for name in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink')}
                return SimpleNamespace(**values,st_file_attributes=0x400)
            try:
                for function in (m.snapshot,m.content.audit_publish):
                    with self.subTest(directory=directory,function=function.__name__),patch.object(Path,'lstat',lstat),patch.object(m.os,'open') as opened:
                        with self.assertRaises(ValueError):function(self.root)
                        opened.assert_not_called()
            finally:
                if directory:path.rmdir()
                else:path.unlink()
    def test_reader_reparse_denied_before_open(self):
        path=self.root/'public.txt';path.write_bytes(b'I_Mortal PUBLIC');info=path.lstat()
        values={name:getattr(info,name) for name in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink')}
        with patch.object(Path,'lstat',return_value=SimpleNamespace(**values,st_file_attributes=0x400)),patch.object(m.os,'open') as opened:
            with self.assertRaises(ValueError):m.content.read_regular(path,64)
            opened.assert_not_called()
if __name__=='__main__':unittest.main()
