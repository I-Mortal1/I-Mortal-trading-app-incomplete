"""I_Mortal public binary metadata bounds; no large files, keys or tools."""
import importlib.util,os,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('binary_bounds',Path(__file__).with_name('dotnet_release_inputs.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()
    def test_hardlinked_binary_denied(self):
        file=self.root/'public.dll';file.write_bytes(b'I_Mortal PUBLIC');os.link(file,self.root/'public-copy.dll')
        with self.assertRaisesRegex(ValueError,'REGULAR_PUBLISH_FILE_REQUIRED'):m.audit_publish(self.root)
    def test_empty_directories_are_not_publish_content(self):
        (self.root/'empty').mkdir()
        with self.assertRaisesRegex(ValueError,'PUBLISH_CONTENT_REQUIRED'):m.audit_publish(self.root)
    def metadata(self,size):
        original=Path.lstat
        def lstat(path,*args,**kwargs):
            info=original(path,*args,**kwargs)
            if path.suffix!='.dll':return info
            values={name:getattr(info,name) for name in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink')}
            values['st_size']=size
            return SimpleNamespace(**values)
        return patch.object(Path,'lstat',lstat)
    def test_oversized_binary_denied_without_content_read(self):
        (self.root/'public.dll').write_bytes(b'PUBLIC')
        with self.metadata(m.MAX_PUBLISH_FILE_BYTES+1),patch.object(m,'read_regular') as reader:
            with self.assertRaisesRegex(ValueError,'PUBLISH_FILE_BYTE_BOUNDS'):m.audit_publish(self.root)
            reader.assert_not_called()
    def test_aggregate_binary_limit_denied_without_content_read(self):
        for index in range(3):(self.root/(str(index)+'.dll')).write_bytes(b'PUBLIC')
        with self.metadata(m.MAX_PUBLISH_FILE_BYTES),patch.object(m,'read_regular') as reader:
            with self.assertRaisesRegex(ValueError,'PUBLISH_TOTAL_BYTE_BOUNDS'):m.audit_publish(self.root)
            reader.assert_not_called()
    def test_binary_boundary_does_not_claim_content_scanning(self):
        for index in range(2):(self.root/(str(index)+'.dll')).write_bytes(b'PUBLIC')
        with patch.object(m,'MAX_PUBLISH_FILE_BYTES',6),patch.object(m,'MAX_PUBLISH_TOTAL_BYTES',12):
            result=m.audit_publish(self.root)
        self.assertEqual(result['binary_or_other_files_not_content_scanned'],2)
        self.assertEqual(result['text_files_checked'],0);self.assertFalse(result['production_ready'])
if __name__=='__main__':unittest.main()
