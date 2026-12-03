"""Execute the exact Android SQL constants on local SQLite, not an Android device."""
from pathlib import Path
import re
import sqlite3
import unittest

SOURCE = Path(__file__).resolve().parents[2] / 'components/android/src/main/kotlin/com/imortal/auth/NativeSqliteRecordQueries.kt'
QUERIES = dict(re.findall(r'const val (\w+) = """(.*?)"""', SOURCE.read_text(), re.S))

class AndroidRecordBounds(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript('''CREATE TABLE metadata(id INTEGER,profile TEXT,generation INTEGER);
        CREATE TABLE credential(id INTEGER,stage TEXT,request TEXT,envelope TEXT,ciphertext BLOB,ciphertext_digest TEXT,activation BLOB,activation_signature BLOB,activation_digest TEXT);
        CREATE TABLE replacement(id INTEGER,stage TEXT,request TEXT,envelope TEXT,ciphertext_digest TEXT,base_generation INTEGER,base_request TEXT,base_envelope TEXT,base_ciphertext_digest TEXT,ciphertext BLOB);''')
        self.digest = 'a' * 64
        self.db.execute('INSERT INTO metadata VALUES(1,?,1)', (self.digest,))
        self.db.execute('INSERT INTO credential VALUES(1,?,?,?,?,?,NULL,NULL,NULL)', ('pending',self.digest,self.digest,b'c'*37,self.digest))
        self.db.execute('INSERT INTO replacement VALUES(1,?,?,?,?,1,?,?,?,?)', ('pending',self.digest,self.digest,self.digest,self.digest,self.digest,self.digest,b'c'*37))
    def tearDown(self):
        self.db.close()
    def row(self, name):
        return self.db.execute(QUERIES[name]).fetchone()
    def test_valid_records_and_cursor_positions_preserved(self):
        self.assertEqual(set(QUERIES), {'metadata','credential','replacement','activation'})
        self.assertEqual(self.row('metadata'), (self.digest,1))
        self.assertEqual(self.row('credential'), ('pending',self.digest,self.digest,b'c'*37,self.digest,None,None,None))
        self.assertEqual(self.row('replacement'), ('pending',self.digest,self.digest,self.digest,1,self.digest,self.digest,self.digest,37,b'c'*37))
        self.assertEqual(self.row('activation'), (None,None,None))
    def test_huge_required_blobs_never_reach_result(self):
        self.db.execute('UPDATE credential SET ciphertext=zeroblob(2097152)')
        self.assertEqual(self.row('credential')[3], b'')
        self.db.execute('UPDATE replacement SET ciphertext=zeroblob(2097152)')
        row = self.row('replacement')
        self.assertEqual(row[8],2097152)
        self.assertEqual(row[9],b'')
    def test_invalid_optional_evidence_does_not_become_absent(self):
        self.db.execute('UPDATE credential SET activation=zeroblob(2097152),activation_signature=zeroblob(65),activation_digest=?', ('x'*100000,))
        self.assertEqual(self.row('activation'), (b'',b'',''))
        self.assertEqual(self.row('credential')[5:], (b'',b'',''))
    def test_valid_activation_maximums_remain_unchanged(self):
        values=(b'p'*4096,b's'*64,self.digest)
        self.db.execute("UPDATE credential SET stage='active',activation=?,activation_signature=?,activation_digest=?", values)
        self.assertEqual(self.row('activation'),values)
        self.assertEqual(self.row('credential')[5:],values)
    def test_oversized_text_and_wrong_blob_types_are_bounded(self):
        self.db.execute('UPDATE credential SET stage=?,request=?,ciphertext=?,activation=?,activation_signature=?', ('x'*100000,'x'*100000,'x'*100000,123,'x'*64))
        row=self.row('credential')
        self.assertEqual((row[0],row[1],row[3],row[5],row[6]), ('','',b'',b'',b''))
    def test_metadata_and_replacement_identity_reject_coercion(self):
        self.db.execute('UPDATE metadata SET profile=?,generation=?', (b'a'*64,'not-an-integer'))
        self.assertEqual(self.row('metadata'),('',0))
        self.db.execute('UPDATE replacement SET base_generation=?,base_request=?', ('x'*100000,'x'*100000))
        row=self.row('replacement')
        self.assertEqual((row[4],row[5]),(0,''))
    def test_generation_limits_and_ciphertext_boundaries(self):
        for value,expected in [(0,0),(-1,0),(9223372036854775807,0),(9223372036854775806,9223372036854775806)]:
            self.db.execute('UPDATE metadata SET generation=?',(value,))
            self.assertEqual(self.row('metadata')[1],expected)
        for size,expected in [(36,0),(37,37),(16420,16420),(16421,0)]:
            self.db.execute('UPDATE credential SET ciphertext=zeroblob(?)',(size,))
            self.assertEqual(len(self.row('credential')[3]),expected)
    def test_duplicates_remain_detectable_with_bounded_result_count(self):
        for name,table in [('metadata','metadata'),('credential','credential'),('activation','credential'),('replacement','replacement')]:
            self.db.execute(f'INSERT INTO {table} SELECT * FROM {table}')
            self.db.execute(f'INSERT INTO {table} SELECT * FROM {table}')
            self.assertEqual(len(self.db.execute(QUERIES[name]).fetchall()),2)

if __name__ == '__main__':
    unittest.main()
