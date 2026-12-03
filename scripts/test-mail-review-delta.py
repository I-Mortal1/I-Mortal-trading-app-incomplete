"""Exercise actual guest reconstruction code against synthetic public archives."""
import hashlib,importlib.util,json
from pathlib import Path
import subprocess,sys,tempfile,unittest,zipfile
spec=importlib.util.spec_from_file_location('delta',Path(__file__).with_name('prepare-mail-review-delta.py'))
delta=importlib.util.module_from_spec(spec);spec.loader.exec_module(delta)
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.base=self.archive('base.zip',{'keep':b'same','change':b'old','remove':b'x'})
        self.current=self.archive('current.zip',{'keep':b'same','change':b'new','new/entry':b'added'})
        self.patch=self.root/'delta.zip'
    def archive(self,name,files):
        path=self.root/name
        with zipfile.ZipFile(path,'x') as z:
            for n,v in files.items():z.writestr(n,v)
        return path
    def sha(self,path):return hashlib.sha256(path.read_bytes()).hexdigest()
    def prepare(self):return delta.prepare(self.base,self.current,self.sha(self.base),self.sha(self.current),self.patch)
    def run_guest(self,*changes):
        args=[str(self.base),str(self.patch),self.sha(self.base),self.sha(self.patch),self.sha(self.current),str(self.root/'review')]
        for index,value in changes:args[index]=value
        return subprocess.run([sys.executable,'-I','-B','-S','-c',delta.GUEST_CODE,*args],capture_output=True,text=True)
    def test_exact_reconstruction_and_removal(self):
        report=self.prepare();self.assertEqual(report['changed_files'],2)
        result=self.run_guest();self.assertEqual(result.returncode,0,result.stderr)
        observed={p.relative_to(self.root/'review').as_posix():p.read_bytes() for p in (self.root/'review').rglob('*') if p.is_file()}
        self.assertEqual(observed,delta.files(self.current.read_bytes()))
    def test_wrong_archive_pin_denies(self):
        with self.assertRaises(ValueError):delta.prepare(self.base,self.current,'0'*64,self.sha(self.current),self.patch)
        self.assertFalse(self.patch.exists())
    def test_wrong_delta_or_target_pin_denies_before_writes(self):
        self.prepare()
        for index in (3,4):
            self.assertNotEqual(self.run_guest((index,'0'*64)).returncode,0)
            self.assertFalse((self.root/'review').exists())
    def test_existing_destination_never_overwritten(self):
        self.prepare();(self.root/'review').mkdir();(self.root/'review/marker').write_bytes(b'keep')
        self.assertNotEqual(self.run_guest().returncode,0);self.assertEqual((self.root/'review/marker').read_bytes(),b'keep')
    def test_path_traversal_denied(self):
        bad=self.archive('bad.zip',{'../escape':b'x'})
        with self.assertRaises(ValueError):delta.files(bad.read_bytes())
    def test_guest_rejects_changed_payload(self):
        self.prepare();files=delta.files(self.patch.read_bytes());files['change']=b'tampered'
        self.patch.unlink();self.archive('delta.zip',files)
        self.assertNotEqual(self.run_guest().returncode,0);self.assertFalse((self.root/'review').exists())
if __name__=='__main__':unittest.main()
