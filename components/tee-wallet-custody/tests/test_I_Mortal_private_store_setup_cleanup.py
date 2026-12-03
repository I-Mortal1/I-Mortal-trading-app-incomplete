"""I_Mortal isolated setup body with public stand-ins; no private store or keys."""
import ast,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
class Denied(Exception):pass
class Connection:
    def __init__(self,close_error=None,journal='wal',busy=5000):self.closed=False;self.close_error=close_error;self.journal=journal;self.busy=busy
    def execute(self,query):
        value=(self.journal,) if query=='PRAGMA journal_mode=WAL' else (self.busy,) if query=='PRAGMA busy_timeout' else (2,)
        return SimpleNamespace(fetchone=lambda:value)
    def close(self):
        self.closed=True
        if self.close_error is not None:raise self.close_error
class Tests(unittest.TestCase):
    def run_setup(self,db,configure=lambda _:None):
        source=ROOT/'components/tee-wallet-custody/imortal_custody/private_sqlite.py'
        function=next(n for n in ast.parse(source.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='connect_private')
        setup=next(n for n in function.body if isinstance(n,ast.Try))
        wrapper=ast.parse('def run(db):\n pass').body[0];wrapper.body=[setup]
        namespace=dict(CustodyDenied=Denied,_configure_private_sqlite=configure)
        exec(compile(ast.fix_missing_locations(ast.Module(body=[wrapper],type_ignores=[])),'<I_Mortal-public-setup-cleanup>','exec'),namespace)
        return namespace['run'](db)
    def test_success_returns_live_connection(self):
        db=Connection();self.assertIs(self.run_setup(db),db);self.assertFalse(db.closed)
    def test_policy_error_closes_and_redacts(self):
        db=Connection()
        def configure(_):raise ValueError('PRIVATE FIXTURE DETAIL')
        with self.assertRaisesRegex(Denied,'^PRIVATE_SQLITE_POLICY_REQUIRED$'):self.run_setup(db,configure)
        self.assertTrue(db.closed)
    def test_handled_interruptions_close_and_propagate(self):
        for kind in (KeyboardInterrupt,SystemExit,GeneratorExit):
            db=Connection()
            def configure(_):raise kind('PUBLIC FIXTURE')
            with self.subTest(kind=kind.__name__),self.assertRaises(kind):self.run_setup(db,configure)
            self.assertTrue(db.closed)
    def test_close_failure_or_interruption_denies_with_fixed_code(self):
        for error in (RuntimeError('PRIVATE FIXTURE DETAIL'),KeyboardInterrupt('PUBLIC FIXTURE')):
            db=Connection(close_error=error)
            def configure(_):raise ValueError('PRIVATE FIXTURE DETAIL')
            with self.subTest(kind=type(error).__name__),self.assertRaisesRegex(Denied,'^PRIVATE_SQLITE_CLOSE_UNCERTAIN$'):self.run_setup(db,configure)
            self.assertTrue(db.closed)
    def test_effective_journal_failure_closes(self):
        db=Connection(journal='delete')
        with self.assertRaisesRegex(Denied,'^PRIVATE_SQLITE_POLICY_REQUIRED$'):self.run_setup(db)
        self.assertTrue(db.closed)
    def test_effective_timeout_failure_closes(self):
        db=Connection(busy=0)
        with self.assertRaisesRegex(Denied,'^PRIVATE_SQLITE_POLICY_REQUIRED$'):self.run_setup(db)
        self.assertTrue(db.closed)
if __name__=='__main__':unittest.main()
