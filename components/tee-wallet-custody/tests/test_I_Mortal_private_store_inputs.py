"""I_Mortal isolated input denial; no filesystem, SQLite or native host calls."""
import ast,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
class Denied(Exception):pass
class Tests(unittest.TestCase):
    def setUp(self):
        source=ROOT/'components/tee-wallet-custody/imortal_custody/private_sqlite.py'
        node=next(n for n in ast.parse(source.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='connect_private')
        # Inactive platform guarantees accepted input shapes cannot reach I/O.
        namespace=dict(Path=Path,os=SimpleNamespace(name='unsupported-public-fixture'),CustodyDenied=Denied)
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<I_Mortal-store-input-fixture>','exec'),namespace)
        self.connect=namespace['connect_private']
    def test_active_path_hook_never_runs(self):
        touched=[]
        class PathLike:
            def __fspath__(self):touched.append(True);return 'public'
        with self.assertRaisesRegex(Denied,'^PRIVATE_STORE_REQUIRED$'):self.connect(PathLike())
        self.assertEqual(touched,[])
    def test_string_subclass_never_coerced(self):
        touched=[]
        class Text(str):
            def __fspath__(self):touched.append('path');return 'public'
            def __str__(self):touched.append('str');return 'public'
        with self.assertRaises(Denied):self.connect(Text('public'))
        self.assertEqual(touched,[])
    def test_flags_require_exact_booleans_without_truth_hooks(self):
        touched=[]
        class Flag:
            def __bool__(self):touched.append(True);return True
        for name in ('create','exclusive'):
            for value in (0,1,'false',None,Flag()):
                with self.subTest(name=name,value_type=type(value).__name__),self.assertRaisesRegex(Denied,'^PRIVATE_STORE_REQUIRED$'):
                    self.connect('public',**{name:value})
        self.assertEqual(touched,[])
    def test_exclusive_without_creation_denies_before_platform_or_files(self):
        with self.assertRaisesRegex(Denied,'^EXCLUSIVE_CREATION_REQUIRED$'):self.connect('public',exclusive=True)
    def test_supported_shapes_still_require_platform_admission(self):
        for path in ('public',Path('public')):
            for create,exclusive in ((False,False),(True,False),(True,True)):
                with self.subTest(path_type=type(path).__name__,create=create,exclusive=exclusive),self.assertRaisesRegex(Denied,'^PRIVATE_STORE_REQUIRED$'):
                    self.connect(path,create=create,exclusive=exclusive)
if __name__=='__main__':unittest.main()
