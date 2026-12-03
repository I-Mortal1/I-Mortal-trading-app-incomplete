"""I_Mortal public in-memory record projections; no native/key acceptance."""
from pathlib import Path
import re,sqlite3,unittest
ROOT=Path(__file__).resolve().parents[3]
SOURCE=ROOT/'components/native-session-storage/DurableNativeSessionStore.cs'
def query(name):
 return re.search(r'private const string '+name+r' = "([^"\n]+)"',SOURCE.read_text()).group(1)
class Tests(unittest.TestCase):
 def database(self):
  db=sqlite3.connect(':memory:');self.addCleanup(db.close)
  # Deliberately weak public fixture tables exercise types even if stored pages
  # bypassed the real STRICT schema constraints. No real store is opened.
  db.execute('create table credential(slot,generation,encrypted)')
  db.execute('create table replacement(slot,base_generation,stage,encrypted)')
  return db
 def test_legitimate_public_blob_boundaries_preserve_bytes(self):
  for size in (1,32768):
   db=self.database();blob=b'P'*size
   db.execute('insert into credential values(1,1,?)',(blob,))
   self.assertEqual(db.execute(query('CredentialQuery')).fetchall(),[(1,size,blob)])
   for stage in ('pending','ack-preparing','ack-prepared'):
    db.execute('delete from replacement')
    db.execute('insert into replacement values(1,1,?,?)',(stage,blob))
    self.assertEqual(db.execute(query('ReplacementQuery')).fetchall(),[(1,stage,size,blob)])
 def test_ciphertext_wrong_type_or_size_is_not_materialized(self):
  for bad in (None,'PUBLIC',1,1.5,b'',b'P'*32769,b'P'*(1024*1024)):
   db=self.database()
   db.execute('insert into credential values(1,1,?)',(bad,))
   db.execute("insert into replacement values(1,1,'pending',?)",(bad,))
   self.assertEqual(db.execute(query('CredentialQuery')).fetchone(),(1,0,b''))
   self.assertEqual(db.execute(query('ReplacementQuery')).fetchone(),(1,'pending',0,b''))
 def test_generation_never_coerces_text_float_blob_null_or_nonpositive(self):
  for bad in ('1',1.0,b'1',None,0,-1):
   db=self.database()
   db.execute("insert into credential values(1,?,X'50')",(bad,))
   db.execute("insert into replacement values(1,?,'pending',X'50')",(bad,))
   self.assertEqual(db.execute(query('CredentialQuery')).fetchone()[0],0)
   self.assertEqual(db.execute(query('ReplacementQuery')).fetchone()[0],0)
 def test_existing_positive_int64_range_is_preserved(self):
  db=self.database()
  db.execute("insert into credential values(1,9223372036854775807,X'50')")
  self.assertEqual(db.execute(query('CredentialQuery')).fetchone()[0],9223372036854775807)
 def test_stage_requires_exact_known_text(self):
  for bad in ('pending\0PUBLIC','PENDING','pending ','pending'+'P'*100000,None,b'pending',1):
   db=self.database();db.execute("insert into replacement values(1,1,?,X'50')",(bad,))
   self.assertEqual(db.execute(query('ReplacementQuery')).fetchone()[1],'')
 def test_duplicate_slot_is_visible_but_row_return_is_bounded(self):
  db=self.database()
  for _ in range(8):
   db.execute("insert into credential values(1,1,X'50')")
   db.execute("insert into replacement values(1,1,'pending',X'50')")
  for name in ('CredentialQuery','ReplacementQuery'):
   self.assertEqual(len(db.execute(query(name)).fetchall()),2)
 def test_unrelated_slots_do_not_become_current_record(self):
  db=self.database()
  db.execute("insert into credential values(2,1,X'50')")
  db.execute("insert into replacement values(2,1,'pending',X'50')")
  self.assertEqual(db.execute(query('CredentialQuery')).fetchall(),[])
  self.assertEqual(db.execute(query('ReplacementQuery')).fetchall(),[])
 def test_all_desktop_record_reads_use_fixed_projections_before_unprotect(self):
  source=SOURCE.read_text()
  load=source.split('private NativeStoredRecord Load(',1)[1].split('private void Check()',1)[0]
  self.assertLess(load.index('query.CommandText = CredentialQuery;'),load.index('protection.Unprotect(ciphertext)'))
  self.assertLess(load.index('generation < 1'),load.index('protection.Unprotect(ciphertext)'))
  texts=[p.read_text() for p in SOURCE.parent.glob('*.cs')]
  self.assertEqual(sum(text.count('CommandText=ReplacementQuery;')+text.count('CommandText = ReplacementQuery;') for text in texts),4)
  self.assertFalse(any('"SELECT base_generation,stage,length(encrypted),encrypted' in text for text in texts))
 def test_other_three_platforms_keep_pre_copy_type_and_size_checks(self):
  android=(ROOT/'components/android/src/main/kotlin/com/imortal/auth/NativeSqliteRecordQueries.kt').read_text()
  self.assertIn("typeof(ciphertext)='blob' AND length(ciphertext) BETWEEN 37 AND 16420 THEN ciphertext ELSE X''",android)
  self.assertIn("typeof(generation)='integer'",android)
  apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeSqliteRecordValue.swift').read_text()
  blob=apple.split('static func blob(',1)[1].split('static func integer(',1)[0]
  self.assertLess(blob.index('== SQLITE_BLOB'),blob.index('Data(bytes:'))
  self.assertLess(blob.index('bytes.contains(count)'),blob.index('Data(bytes:'))
  integer=apple.split('static func integer(',1)[1]
  self.assertIn('== SQLITE_INTEGER',integer)
if __name__=='__main__':unittest.main()
