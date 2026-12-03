"""I_Mortal in-memory SQLite behavior; not protected filesystem/native acceptance."""
import sqlite3,unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.private_sqlite import _configure_private_sqlite
class Tests(unittest.TestCase):
    def database(self):
        db=sqlite3.connect(':memory:',isolation_level=None);self.addCleanup(db.close);_configure_private_sqlite(db);return db
    def test_normal_transaction_commit_and_rollback_work(self):
        db=self.database();db.execute('create table records(id integer primary key, value text)')
        db.execute('begin immediate');db.execute("insert into records(value) values('public synthetic row')");db.execute('commit')
        db.execute('begin immediate');db.execute('delete from records');db.execute('rollback')
        self.assertEqual(db.execute('select count(*) from records').fetchone(),(1,))
    def test_untrusted_schema_cannot_execute_application_function(self):
        db=self.database();calls=[];db.create_function('I_Mortal_fixture_callback',0,lambda:calls.append('called') or 1)
        db.execute('create view poisoned as select I_Mortal_fixture_callback()')
        with self.assertRaises(sqlite3.DatabaseError):db.execute('select * from poisoned').fetchall()
        self.assertEqual(calls,[])
    def test_schema_rewrite_denied_even_after_writable_schema_request(self):
        db=self.database();db.execute('create table records(value text)');db.execute('pragma writable_schema=ON')
        with self.assertRaises(sqlite3.DatabaseError):db.execute("update sqlite_schema set sql='invalid' where name='records'")
    def test_extension_loading_denied(self):
        db=self.database()
        with self.assertRaises(sqlite3.DatabaseError):db.execute("select load_extension('I_Mortal_nonexistent_fixture')")
    def test_exact_policy_flags_are_observed(self):
        db=self.database()
        for name,enabled in (('SQLITE_DBCONFIG_DEFENSIVE',True),('SQLITE_DBCONFIG_TRUSTED_SCHEMA',False),('SQLITE_DBCONFIG_WRITABLE_SCHEMA',False),('SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION',False)):
            self.assertIs(db.getconfig(getattr(sqlite3,name)),enabled)
    def test_triggers_cannot_execute_on_insert(self):
        db=self.database();db.execute('create table records(value text)');db.execute('create table audit(value text)')
        db.execute('create trigger fixture after insert on records begin insert into audit values(NEW.value); end')
        db.execute("insert into records values('public fixture')")
        self.assertEqual(db.execute('select count(*) from audit').fetchone(),(0,))
    def test_views_cannot_be_read(self):
        db=self.database();db.execute('create view fixture as select 1')
        with self.assertRaises(sqlite3.DatabaseError):db.execute('select * from fixture').fetchall()
    def test_double_quoted_string_fallback_is_disabled(self):
        db=self.database()
        with self.assertRaises(sqlite3.DatabaseError):db.execute('select "not_a_column"').fetchall()
        self.assertEqual(db.execute("select 'normal literal'").fetchone(),('normal literal',))
    def test_attach_is_denied_and_limits_observed(self):
        db=self.database()
        with self.assertRaises(sqlite3.DatabaseError):db.execute("attach database ':memory:' as fixture")
        for name in ('SQLITE_LIMIT_ATTACHED','SQLITE_LIMIT_TRIGGER_DEPTH','SQLITE_LIMIT_WORKER_THREADS'):
            self.assertEqual(db.getlimit(getattr(sqlite3,name)),0)
    def test_additional_flags_are_observed_disabled(self):
        db=self.database()
        for name in ('SQLITE_DBCONFIG_DQS_DDL','SQLITE_DBCONFIG_DQS_DML','SQLITE_DBCONFIG_ENABLE_TRIGGER','SQLITE_DBCONFIG_ENABLE_VIEW','SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER'):
            self.assertIs(db.getconfig(getattr(sqlite3,name)),False)
    def test_custom_connection_object_rejected_without_methods(self):
        class Poison:
            def __getattribute__(self,name):raise AssertionError('custom connection touched')
        with self.assertRaises(CustodyDenied):_configure_private_sqlite(Poison())
    def test_temporary_storage_is_effectively_memory(self):
        db=self.database();self.assertEqual(db.execute('PRAGMA temp_store').fetchall(),[(2,)])
    def test_public_temporary_table_remains_usable(self):
        db=self.database();db.execute('create temp table public_fixture(value integer)')
        db.execute('insert into public_fixture values(1)')
        self.assertEqual(db.execute('select value from public_fixture').fetchall(),[(1,)])
    def test_simulated_file_only_configuration_denies(self):
        db=sqlite3.connect(':memory:');self.addCleanup(db.close)
        db.create_function('sqlite_compileoption_used',1,lambda _:1)
        with self.assertRaisesRegex(CustodyDenied,'^PRIVATE_SQLITE_POLICY_REQUIRED$'):_configure_private_sqlite(db)
if __name__=='__main__':unittest.main()
