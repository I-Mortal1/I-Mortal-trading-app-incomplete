"""I_Mortal SQL/source contracts; NOT compiled Kotlin/Swift/.NET acceptance."""
import json,re,sqlite3,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
FILES={
 'desktop':ROOT/'components/native-session-storage/DurableNativeSessionStore.cs',
 'android':ROOT/'components/android/src/main/kotlin/com/imortal/auth/NativeSqliteSchemaPolicy.kt',
 'apple':ROOT/'components/apple/Sources/IMortalBiometricLogin/NativeSqliteSchemaPolicy.swift'}
def tables(platform):
 text=FILES[platform].read_text()
 if platform=='desktop':
  constants=dict(re.findall(r'private const string (Schema|ReplacementSchema) = "([^"\n]+)"',text))
  return {'credential':constants['Schema'],'replacement':constants['ReplacementSchema']}
 return dict(re.findall(r'"(metadata|credential|replacement)"(?: to |: )"(CREATE TABLE [^"\n]+)"',text))
def query(platform):return re.search(r'"(SELECT CASE WHEN typeof\(type\)[^"\n]+)"',FILES[platform].read_text()).group(1)
def accepted(db,platform,catalog=False):
 expected=tables(platform);seen=set()
 sql_query=query(platform).replace('FROM sqlite_master','FROM public_catalog') if catalog else query(platform)
 for values in db.execute(sql_query):
  if len(values)!=4:return False
  for value,maximum in zip(values,(16,128,128,4096)):
   if type(value) is not str or not 1<=len(value)<=maximum or any(not 0x20<=ord(c)<=0x7e for c in value):return False
  kind,name,owner,sql=values
  required='CREATE TABLE android_metadata (locale TEXT)' if platform=='android' and name=='android_metadata' else expected.get(name)
  if required is None or kind!='table' or owner!=name or sql!=required or name in seen:return False
  seen.add(name)
 return seen.issuperset(expected) and len(seen) in (3,4) if platform=='android' else seen==set(expected)
class Tests(unittest.TestCase):
 def database(self,platform):
  db=sqlite3.connect(':memory:');self.addCleanup(db.close)
  for sql in tables(platform).values():db.execute(sql)
  return db
 def test_both_mobile_schemas_preserve_original_ddl(self):
  before=json.loads((ROOT/'artifacts/I_Mortal-mobile-session-schema-20261108/schema-before.json').read_text())
  for platform in ('apple','android'):self.assertEqual(tables(platform),before[platform])
 def test_valid_platform_schema_accepted(self):
  for platform in FILES:self.assertTrue(accepted(self.database(platform),platform))
 def test_extra_view_rejected_without_calling_its_function(self):
  for platform in FILES:
   db=self.database(platform);calls=[];db.create_function('I_Mortal_fixture',0,lambda:calls.append(1) or 1)
   db.execute('create view poison as select I_Mortal_fixture()')
   self.assertFalse(accepted(db,platform));self.assertEqual(calls,[])
 def test_added_trigger_rejected(self):
  for platform in FILES:
   db=self.database(platform);db.execute('create trigger poison after insert on credential begin select 1; end')
   self.assertFalse(accepted(db,platform))
 def test_modified_table_definition_rejected(self):
  for platform in FILES:
   db=self.database(platform);db.execute('alter table credential add column unexpected text')
   self.assertFalse(accepted(db,platform))
 def test_missing_table_rejected(self):
  for platform in FILES:
   db=self.database(platform);db.execute('drop table replacement');self.assertFalse(accepted(db,platform))
 def test_android_optional_system_locale_table_exact_only(self):
  db=self.database('android');db.execute('CREATE TABLE android_metadata (locale TEXT)');self.assertTrue(accepted(db,'android'))
  db.execute('alter table android_metadata add column unexpected text');self.assertFalse(accepted(db,'android'))
 def test_android_system_name_cannot_hide_trigger(self):
  db=self.database('android');db.execute('create trigger android_metadata after insert on credential begin select 1; end')
  self.assertFalse(accepted(db,'android'))
 def test_object_count_bound_rejects_extra_tables(self):
  for platform in FILES:
   db=self.database(platform)
   for i in range(8):db.execute(f'create table extra_{i}(value text)')
   self.assertFalse(accepted(db,platform))
 def test_mobile_transactions_verify_before_read_and_before_commit(self):
  android=(ROOT/'components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt').read_text()
  self.assertIn('NativeSqliteSchemaPolicy.verify(db)\n                val generation=meta(db)',android)
  self.assertIn('val value=block(db);NativeSqliteSchemaPolicy.verify(db);NativeSqliteConnectionPolicy.verifyStoreVersion(db);profile.check()',android)
  apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift').read_text()
  self.assertIn('try NativeSqliteSchemaPolicy.verify(connection); _ = try generation(connection)',apple)
  self.assertIn('let result = try body(connection)\n            try NativeSqliteSchemaPolicy.verify(connection)',apple)
 def test_windows_linux_inventory_does_not_hide_internal_prefix(self):
  s=(ROOT/'components/native-session-storage/DurableNativeSessionStore.cs').read_text()
  self.assertIn('VerifySchema(connection)',s);self.assertNotIn("name NOT GLOB 'sqlite_*'",s)
  db=self.catalog('desktop')
  db.execute('insert into public_catalog values(?,?,?,?)',('table','sqlite_hidden','sqlite_hidden','CREATE TABLE sqlite_hidden(value TEXT)'))
  self.assertFalse(accepted(db,'desktop',True))
 def catalog(self,platform):
  source=self.database(platform)
  rows=source.execute('select type,name,tbl_name,sql from sqlite_master').fetchall()
  db=sqlite3.connect(':memory:');self.addCleanup(db.close)
  db.execute('create table public_catalog(type,name,tbl_name,sql)')
  db.executemany('insert into public_catalog values(?,?,?,?)',rows)
  return db
 def test_all_five_targets_share_bounded_inventory_query(self):
  self.assertEqual(len({query(platform) for platform in FILES}),1)
  self.assertIn('LIMIT 5',query('desktop'))
  self.assertEqual(len(tables('desktop')),2)
 def test_valid_public_catalog_records_remain_accepted(self):
  for platform in FILES:self.assertTrue(accepted(self.catalog(platform),platform,True))
 def test_embedded_nul_suffix_is_not_truncated_into_trusted_schema(self):
  for platform in FILES:
   for field in ('type','name','tbl_name','sql'):
    db=self.catalog(platform)
    db.execute(f'update public_catalog set {field}={field} || char(0) || ? where name=?',('PUBLIC_SUFFIX','credential'))
    self.assertFalse(accepted(db,platform,True),(platform,field))
 def test_blob_or_numeric_fields_are_not_coerced_into_schema_text(self):
  for platform in FILES:
   for field in ('type','name','tbl_name','sql'):
    db=self.catalog(platform);db.execute(f'update public_catalog set {field}=CAST({field} AS BLOB) where name=?',('credential',))
    self.assertFalse(accepted(db,platform,True),(platform,field))
    db=self.catalog(platform);db.execute(f'update public_catalog set {field}=3 where name=?',('credential',))
    self.assertFalse(accepted(db,platform,True),(platform,field))
 def test_oversized_and_non_ascii_schema_fields_are_rejected(self):
  for platform in FILES:
   for field,maximum in zip(('type','name','tbl_name','sql'),(16,128,128,4096)):
    for bad in ('x'*(maximum+1),'PUBLIC_\u00e9'):
     db=self.catalog(platform);db.execute(f'update public_catalog set {field}=? where name=?',(bad,'credential'))
     self.assertFalse(accepted(db,platform,True),(platform,field))
 def test_duplicate_schema_entry_is_denied(self):
  for platform in FILES:
   db=self.catalog(platform);db.execute("insert into public_catalog select * from public_catalog where name='credential'")
   self.assertFalse(accepted(db,platform,True))
 def test_apple_schema_uses_complete_byte_length_not_c_string(self):
  source=FILES['apple'].read_text()
  self.assertNotIn('String(cString:',source)
  self.assertIn('sqlite3_column_bytes(query,Int32(index))',source)
  self.assertIn('String(bytes:bytes,encoding:.utf8)',source)
 def test_android_requires_text_cursor_fields(self):
  self.assertIn('cursor.getType(index)==Cursor.FIELD_TYPE_STRING',FILES['android'].read_text())
 def test_schema_check_sees_uncommitted_extra_object(self):
  for platform in FILES:
   db=self.database(platform);db.execute('BEGIN IMMEDIATE')
   self.assertTrue(accepted(db,platform))
   db.execute('CREATE VIEW unexpected_in_transaction AS SELECT 1')
   self.assertFalse(accepted(db,platform))
   db.rollback()
   self.assertTrue(accepted(db,platform))
 def test_legitimate_empty_transaction_remains_acceptable(self):
  for platform in FILES:
   db=self.database(platform);db.execute('BEGIN IMMEDIATE')
   self.assertTrue(accepted(db,platform));db.commit()
   self.assertTrue(accepted(db,platform))
 def test_desktop_reads_check_schema_inside_their_transaction(self):
  source=FILES['desktop'].read_text()
  load=source.split('private NativeStoredRecord Load(',1)[1].split('private void Check()',1)[0]
  self.assertLess(load.index('VerifySchema(connection, transaction)'),load.index('query.ExecuteReader()'))
  verifier=source.split('private static void VerifySchema(',1)[1].split('private static void CommitChecked(',1)[0]
  self.assertIn('SqliteTransaction? transaction = null',verifier)
  self.assertIn('command.Transaction = transaction;',verifier)
 def test_every_desktop_commit_uses_checked_boundary(self):
  directory=ROOT/'components/native-session-storage'
  sources={p.name:p.read_text() for p in directory.glob('*.cs')}
  direct=[(name,match.group()) for name,source in sources.items() for match in re.finditer(r'\b\w+\.Commit\s*\(',source)]
  self.assertEqual(direct,[('DurableNativeSessionStore.cs','transaction.Commit(')])
  source=sources['DurableNativeSessionStore.cs']
  helper=source.split('private static void CommitChecked(',1)[1].split('private static void Execute(',1)[0]
  self.assertLess(helper.index('VerifySchema(connection, transaction)'),helper.index('transaction.Commit()'))
  calls=sum(len(re.findall(r'\bCommitChecked\s*\(',text)) for text in sources.values())-1
  self.assertEqual(calls,7)
if __name__=='__main__':unittest.main()
