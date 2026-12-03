"""I_Mortal public SQLite identity/readback checks, not native execution."""
from pathlib import Path
import sqlite3,unittest
ROOT=Path(__file__).resolve().parents[3]
def require(db,sql,expected):
 rows=db.execute(sql).fetchall()
 if len(rows)!=1 or len(rows[0])!=1 or type(rows[0][0]) is not type(expected) or rows[0][0]!=expected:
  raise ValueError('I_Mortal_PUBLIC_POLICY_DENIED')
class Tests(unittest.TestCase):
 def database(self):
  db=sqlite3.connect(':memory:');self.addCleanup(db.close);return db
 def test_current_version_is_exact_single_integer(self):
  db=self.database();db.execute('PRAGMA user_version=3');require(db,'PRAGMA user_version',3)
 def test_wrong_scalar_type_value_or_shape_is_denied(self):
  db=self.database()
  for sql in ("SELECT '3'",'SELECT 3.0','SELECT NULL','SELECT 2','SELECT 3,3','SELECT 3 UNION ALL SELECT 3','SELECT 3 WHERE 0'):
   with self.subTest(sql=sql),self.assertRaises(ValueError):require(db,sql,3)
 def test_transaction_version_change_is_visible_and_rollback_restores_it(self):
  db=self.database();db.execute('PRAGMA user_version=3');db.execute('BEGIN IMMEDIATE')
  db.execute('PRAGMA user_version=4')
  with self.assertRaises(ValueError):require(db,'PRAGMA user_version',3)
  db.rollback();require(db,'PRAGMA user_version',3)
 def test_desktop_application_id_is_checked_independently(self):
  db=self.database();db.execute('PRAGMA user_version=3');db.execute('PRAGMA application_id=1229803091')
  require(db,'PRAGMA application_id',0x494d4e53)
  db.execute('PRAGMA application_id=0')
  with self.assertRaises(ValueError):require(db,'PRAGMA application_id',0x494d4e53)
 def test_journal_mode_request_is_not_effective_delete_confirmation(self):
  db=self.database()
  self.assertEqual(db.execute('PRAGMA journal_mode=DELETE').fetchone(),('memory',))
  with self.assertRaises(ValueError):require(db,'PRAGMA journal_mode','delete')
 def test_journal_result_rejects_suffix_case_blob_and_extra_rows(self):
  db=self.database();require(db,"SELECT 'delete'",'delete')
  for sql in ("SELECT 'DELETE'","SELECT 'delete' || char(0) || 'PUBLIC'","SELECT CAST('delete' AS BLOB)","SELECT 'delete' UNION ALL SELECT 'delete'"):
   with self.subTest(sql=sql),self.assertRaises(ValueError):require(db,sql,'delete')
 def test_all_five_targets_have_strict_fixed_version_entrypoints(self):
  desktop=(ROOT/'components/native-session-storage/NativeSqliteConnectionPolicy.cs').read_text()
  apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeSqliteConnectionPolicy.swift').read_text()
  android=(ROOT/'components/android/src/main/kotlin/com/imortal/auth/NativeSqliteConnectionPolicy.kt').read_text()
  for source in (desktop,apple,android):self.assertIn('"PRAGMA user_version", 3',source)
  self.assertIn('command.Transaction = transaction;',desktop)
  self.assertIn('reader.GetValue(0) is not long actual',desktop)
  self.assertIn('sqlite3_column_int64(query, 0) == Int64(expected)',apple)
  self.assertIn('it.getType(0) == Cursor.FIELD_TYPE_INTEGER',android)
  self.assertNotIn('.equals("delete", true)',android)
 def test_version_checked_before_commit_all_five_and_no_legacy_converters(self):
  desktop=(ROOT/'components/native-session-storage/DurableNativeSessionStore.cs').read_text()
  helper=desktop.split('private static void CommitChecked(',1)[1]
  self.assertLess(helper.index('VerifyStoreIdentity(connection, ApplicationId, transaction)'),helper.index('transaction.Commit()'))
  self.assertNotIn('Convert.ToInt64(shape.ExecuteScalar())',desktop)
  apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift').read_text()
  self.assertLess(apple.index('try NativeSqliteConnectionPolicy.verifyStoreVersion(connection)'),apple.index('try exec(connection, "COMMIT")'))
  self.assertNotIn('sqlite3_column_int(version, 0)',apple)
  android=(ROOT/'components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt').read_text()
  self.assertIn('verifyStoreVersion(db);profile.check();checkPath();db.setTransactionSuccessful()',android)
  self.assertIn('verifyStoreVersion(db);profile.check();db.setTransactionSuccessful()',android)
  self.assertNotIn('it.getInt(0)==3',android)
if __name__=='__main__':unittest.main()
