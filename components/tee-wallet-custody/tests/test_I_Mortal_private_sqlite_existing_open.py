"""I_Mortal extracted public SQLite open fixture; not private-store acceptance."""
import ast,sqlite3,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
class Denied(Exception):pass
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve()
        tree=ast.parse((ROOT/'components/tee-wallet-custody/imortal_custody/private_sqlite.py').read_text())
        function=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='_open_existing_private_sqlite')
        namespace=dict(sqlite3=sqlite3,CustodyDenied=Denied)
        exec(compile(ast.Module(body=[function],type_ignores=[]),'<I_Mortal-public-sqlite-open>','exec'),namespace)
        self.open=namespace['_open_existing_private_sqlite']
    def test_missing_file_denies_without_creating_it(self):
        path=self.root/'missing.sqlite'
        with self.assertRaisesRegex(Denied,'^PRIVATE_STORE_REQUIRED$'):self.open(path)
        self.assertFalse(path.exists())
    def test_explicitly_created_file_remains_writable(self):
        path=self.root/'public.sqlite';path.touch()
        db=self.open(path)
        try:
            db.execute('create table public_fixture(value integer)');db.execute('insert into public_fixture values(1)')
            self.assertEqual(db.execute('select value from public_fixture').fetchone(),(1,))
        finally:db.close()
    def test_public_filename_uri_escaping_is_preserved(self):
        path=self.root/'I_Mortal public #%.sqlite';path.touch();db=self.open(path)
        try:db.execute('create table public_fixture(value integer)')
        finally:db.close()
        self.assertEqual({p.name for p in self.root.iterdir()},{path.name})
    def test_removed_file_is_not_recreated(self):
        path=self.root/'public.sqlite';path.touch();path.unlink()
        with self.assertRaises(Denied):self.open(path)
        self.assertFalse(path.exists())
    def test_missing_parent_is_not_created(self):
        path=self.root/'missing'/'public.sqlite'
        with self.assertRaises(Denied):self.open(path)
        self.assertFalse(path.parent.exists())
if __name__=='__main__':unittest.main()
