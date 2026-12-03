"""I_Mortal public metadata fixtures, not OS/TEE or VFS acceptance."""
import ast,stat,unittest
from pathlib import Path
from types import SimpleNamespace

SOURCE=Path(__file__).resolve().parents[1]/'imortal_custody/private_sqlite.py'
class Denied(Exception):pass
class Tests(unittest.TestCase):
    def check(self,entries):
        seen=[]
        class PublicPath:
            def __init__(self,name):self.name=name
            def lstat(self):
                seen.append(self.name)
                result=entries.get(self.name,FileNotFoundError())
                if isinstance(result,Exception):raise result
                return result
        function=next(n for n in ast.parse(SOURCE.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='_check_private_sidecars')
        ns=dict(Path=PublicPath,stat=stat,os=SimpleNamespace(getuid=lambda:1234),CustodyDenied=Denied)
        exec(compile(ast.Module(body=[function],type_ignores=[]),'<I_Mortal-public-sidecar-policy>','exec'),ns)
        ns['_check_private_sidecars']('/public.db')
        return seen
    def metadata(self,**changes):
        values=dict(st_mode=stat.S_IFREG|0o600,st_uid=1234,st_nlink=1);values.update(changes)
        return SimpleNamespace(**values)
    def test_absent_companions(self):self.assertEqual(len(self.check({})),3)
    def test_private_companions(self):self.assertEqual(len(self.check({'/public.db'+s:self.metadata() for s in ('-wal','-shm','-journal')})),3)
    def test_shared_permissions(self):
        for s in ('-wal','-shm','-journal'):
            with self.subTest(suffix=s),self.assertRaises(Denied):self.check({'/public.db'+s:self.metadata(st_mode=stat.S_IFREG|0o640)})
    def test_foreign_owner(self):
        with self.assertRaises(Denied):self.check({'/public.db-wal':self.metadata(st_uid=9999)})
    def test_hardlink(self):
        with self.assertRaises(Denied):self.check({'/public.db-shm':self.metadata(st_nlink=2)})
    def test_symlink_and_directory(self):
        for kind in (stat.S_IFLNK,stat.S_IFDIR):
            with self.subTest(kind=kind),self.assertRaises(Denied):self.check({'/public.db-journal':self.metadata(st_mode=kind|0o600)})
    def test_metadata_failure_is_not_absence(self):
        for error in (PermissionError(),OSError('public fixture')):
            with self.assertRaisesRegex(Denied,'^PRIVATE_STORE_REQUIRED$'):self.check({'/public.db-wal':error})
    def test_check_precedes_sqlite_open(self):
        function=next(n for n in ast.parse(SOURCE.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='connect_private')
        checks=[n.lineno for n in ast.walk(function) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='_check_private_sidecars']
        opened=[n.lineno for n in ast.walk(function) if isinstance(n,ast.Call) and
                (isinstance(n.func,ast.Name) and n.func.id=='_open_existing_private_sqlite' or
                 isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id=='os' and n.func.attr=='open')]
        self.assertEqual(len(checks),2)
        self.assertLess(min(checks),min(opened))
if __name__=='__main__':unittest.main()
