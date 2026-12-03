"""I_Mortal public stream snapshot tests; no transforms, keys or builds."""
import hashlib,importlib.util,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('snapshot_review',Path(__file__).with_name('publish_managed.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
FIELDS=('st_dev','st_ino','st_size','st_mtime_ns','st_mode','st_nlink','st_ctime_ns')
def changed(info,field):
    values={name:getattr(info,name) for name in FIELDS};values[field]+=1
    return SimpleNamespace(**values)
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve();self.path=self.root/'public.dll'
        self.data=b'I_Mortal PUBLIC\r\n\x1a\x00\xff';self.path.write_bytes(self.data)
    def test_public_binary_exact_digest(self):self.assertEqual(m.snapshot(self.root),{'public.dll':hashlib.sha256(self.data).hexdigest()})
    def test_handle_metadata_drift_denied(self):
        original=m.os.fstat
        for field in FIELDS:
            calls=[]
            def fstat(fd):
                value=original(fd);calls.append(1)
                return changed(value,field) if len(calls)==2 else value
            with self.subTest(field=field),patch.object(m.os,'fstat',fstat):
                with self.assertRaisesRegex(ValueError,'PUBLISH_INPUT_CHANGED'):m.snapshot(self.root)
    def test_final_path_metadata_drift_denied(self):
        original=Path.lstat
        for field in FIELDS[:-1]:
            calls=[]
            def lstat(path,*args,**kwargs):
                value=original(path,*args,**kwargs)
                if path==self.path:
                    calls.append(1)
                    if len(calls)==2:return changed(value,field)
                return value
            with self.subTest(field=field),patch.object(Path,'lstat',lstat):
                with self.assertRaisesRegex(ValueError,'PUBLISH_INPUT_CHANGED'):m.snapshot(self.root)
    def test_short_stream_denied(self):
        original=m.os.fdopen
        class Short:
            def __init__(self,fd,*args):self.stream=original(fd,*args);self.used=False
            def __enter__(self):return self
            def read(self,count):
                if self.used:return b''
                self.used=True;return self.stream.read(count)[:-1]
            def __exit__(self,*args):self.stream.close()
        with patch.object(m.os,'fdopen',Short):
            with self.assertRaisesRegex(ValueError,'PUBLISH_INPUT_CHANGED'):m.snapshot(self.root)
if __name__=='__main__':unittest.main()
