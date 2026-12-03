"""I_Mortal bounded reader with fake OS/paths and public bytes only."""
import ast,io,stat,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
class ReviewReadBudgetTests(unittest.TestCase):
    def reader(self,data,size):
        tree=ast.parse((ROOT/'deployment/registration-core/immutable-worker/build-candidate.py').read_text(encoding='utf-8'))
        function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='regular')
        events=[]
        class PublicPath:
            def resolve(self):return self
        class Source(io.BytesIO):
            def read(self,count):events.append(('read',count));return super().read(count)
        snapshot=SimpleNamespace(st_mode=stat.S_IFREG,st_nlink=1,st_size=size,st_ino=1,st_mtime_ns=1,st_ctime_ns=1)
        os=SimpleNamespace(O_RDONLY=0,O_NONBLOCK=0,O_NOFOLLOW=0,O_CLOEXEC=0,open=lambda *args:events.append(('open',)) or 1,fstat=lambda fd:snapshot,dup=lambda fd:fd,fdopen=lambda *args:Source(data),close=lambda fd:events.append(('close',)))
        namespace={'MAX_FILE':256*1024*1024,'Path':lambda value:PublicPath(),'os':os,'stat':stat}
        exec(compile(ast.Module(body=[function],type_ignores=[]),'<public-budget-reader>','exec'),namespace)
        return namespace['regular'],events
    def test_oversized_metadata_rejected_before_read(self):
        read,events=self.reader(b'public',9)
        with self.assertRaisesRegex(ValueError,'source type/size'):read('public',max_bytes=8)
        self.assertNotIn('read',[e[0] for e in events]);self.assertEqual(events[-1],('close',))
    def test_read_is_bounded_and_exact(self):
        read,events=self.reader(b'public',6);self.assertEqual(read('public',max_bytes=8),b'public');self.assertIn(('read',9),events)
    def test_growth_after_stat_does_not_return_extra_bytes(self):
        read,events=self.reader(b'public-extra',6)
        with self.assertRaisesRegex(ValueError,'source changed'):read('public',max_bytes=8)
        self.assertIn(('read',9),events)
    def test_invalid_limits_deny_before_open(self):
        for limit in [True,0,-1,256*1024*1024+1,'8']:
            read,events=self.reader(b'public',6)
            with self.assertRaisesRegex(ValueError,'source budget'):read('public',max_bytes=limit)
            self.assertFalse(events)
if __name__=='__main__':unittest.main(verbosity=2)
