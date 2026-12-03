"""I_Mortal public anchor response checks; in-memory SQLite, no file custody."""
import sqlite3
import tempfile
from pathlib import Path
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal,GENESIS,_configure_durability

class Tests(unittest.TestCase):
    def test_file_sqlite_durability_configuration_is_read_back(self):
        with tempfile.TemporaryDirectory(prefix='I_Mortal-public-sqlite-') as folder:
            db=sqlite3.connect(Path(folder)/'public-fixture.db',isolation_level=None)
            try:
                db.execute('PRAGMA synchronous=OFF')
                self.assertIsNone(_configure_durability(db))
                self.assertEqual(db.execute('PRAGMA journal_mode').fetchone(),('wal',))
                self.assertEqual(db.execute('PRAGMA synchronous').fetchone(),(2,))
            finally:db.close()
    def test_non_wal_memory_database_is_not_accepted_as_durable(self):
        db=sqlite3.connect(':memory:',isolation_level=None)
        try:
            with self.assertRaisesRegex(CustodyDenied,'^JOURNAL_DURABILITY_CONFIGURATION_UNACCEPTED$'):_configure_durability(db)
        finally:db.close()
    def append_case(self,mode):
        class Anchor:
            def __init__(self):self.head={'sequence':0,'head':GENESIS};self.advanced=False
            def read(self,stream):
                if self.advanced and mode=='read-error':raise CustodyDenied('PUBLIC_ADAPTER_DETAIL')
                return dict(self.head)
            def compare_and_swap(self,stream,previous,current):
                self.advanced=True
                if mode!='false-ack':self.head=dict(current)
                if mode=='drift-after':journal.db.execute('PRAGMA synchronous=OFF')
                return True
        journal=AuthorizationJournal.__new__(AuthorizationJournal)
        folder=tempfile.TemporaryDirectory(prefix='I_Mortal-public-append-')
        journal.db=sqlite3.connect(Path(folder.name)/'public.db',isolation_level=None);journal.stream='1'*64;journal.anchor=Anchor()
        journal._anchor_methods=(journal.anchor.read,journal.anchor.compare_and_swap)
        _configure_durability(journal.db)
        journal.db.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,head TEXT NOT NULL)')
        if mode=='drift-before':journal.db.execute('PRAGMA synchronous=OFF')
        event={'request_id':'2'*64,'state':'public-fixture'}
        def make(state):
            if mode=='reentrant':
                with self.assertRaisesRegex(CustodyDenied,'^JOURNAL_TRANSACTION_ALREADY_ACTIVE$'):
                    journal._append(lambda nested:event)
                self.assertTrue(journal.db.in_transaction)
            if mode=='premature':journal.db.execute('COMMIT')
            return event
        if mode=='foreign':
            journal.db.execute('BEGIN IMMEDIATE')
            journal.db.execute('INSERT INTO events VALUES(1,?,?)',('{}','3'*64))
        try:
            if mode in ('valid','reentrant'):self.assertEqual(journal._append(make),event)
            else:
                code='JOURNAL_DURABILITY_CONFIGURATION_UNACCEPTED' if mode.startswith('drift-') else 'JOURNAL_COMMIT_UNCERTAIN'
                if mode=='foreign':code='JOURNAL_TRANSACTION_ALREADY_ACTIVE'
                if mode=='premature':code='JOURNAL_TRANSACTION_OWNERSHIP_LOST'
                with self.assertRaisesRegex(CustodyDenied,'^'+code+'$') as caught:journal._append(make)
                if mode not in ('foreign','premature'):self.assertTrue(caught.exception.__suppress_context__)
                self.assertNotIn('PUBLIC_ADAPTER_DETAIL',str(caught.exception))
            self.assertEqual(journal.db.execute('SELECT COUNT(*) FROM events').fetchone()[0],0 if mode in ('drift-before','premature') else 1)
            if mode in ('drift-before','foreign','premature'):self.assertFalse(journal.anchor.advanced)
            self.assertEqual(journal.db.in_transaction,mode=='foreign')
        finally:journal.db.close();folder.cleanup()
    def test_confirmed_cas_and_exact_readback_remain_usable(self):self.append_case('valid')
    def test_true_cas_without_advance_denies_and_keeps_commit(self):self.append_case('false-ack')
    def test_post_commit_read_error_denies_without_adapter_details(self):self.append_case('read-error')
    def test_durability_drift_before_append_denies_without_commit(self):self.append_case('drift-before')
    def test_durability_drift_after_commit_denies_without_erasing_record(self):self.append_case('drift-after')
    def test_foreign_transaction_is_not_rolled_back(self):self.append_case('foreign')
    def test_nested_append_denial_preserves_outer_append(self):self.append_case('reentrant')
    def test_callback_ending_owned_transaction_denies_before_insert(self):self.append_case('premature')
    def current(self,value=None,error=None):
        class Anchor:
            def read(self,stream):
                if error is not None:raise error
                return value
            def compare_and_swap(self,stream,previous,current):
                raise AssertionError('read-only fixture unexpectedly wrote its anchor')
        journal=AuthorizationJournal.__new__(AuthorizationJournal)
        journal.db=sqlite3.connect(':memory:');journal.stream='1'*64;journal.anchor=Anchor()
        journal._anchor_methods=(journal.anchor.read,journal.anchor.compare_and_swap)
        journal.db.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,head TEXT NOT NULL)')
        try:return journal._current()
        finally:journal.db.close()
    def test_exact_genesis_checkpoint_remains_usable(self):
        self.assertEqual(self.current({'sequence':0,'head':GENESIS}),(0,GENESIS,{}))
    def test_boolean_float_and_unbounded_sequences_rejected(self):
        for sequence in (False,True,0.0,-1,2**63):
            with self.subTest(sequence=sequence),self.assertRaisesRegex(CustodyDenied,'^JOURNAL_ANCHOR_MISMATCH$'):
                self.current({'sequence':sequence,'head':GENESIS})
    def test_unknown_fields_and_malformed_heads_rejected(self):
        for value in ({'sequence':0,'head':GENESIS,'approved':True},{'sequence':0},{'sequence':0,'head':'A'*64},{'sequence':0,'head':None}):
            with self.assertRaises(CustodyDenied):self.current(value)
    def test_active_response_objects_do_not_execute_equality(self):
        calls=[]
        class Active:
            def __eq__(self,other):calls.append('eq');return True
            def __ne__(self,other):calls.append('ne');return False
        class ActiveDict(dict):
            def __ne__(self,other):calls.append('dict-ne');return False
        for value in (Active(),ActiveDict(sequence=0,head=GENESIS),{'sequence':Active(),'head':GENESIS},{'sequence':0,'head':Active()}):
            with self.assertRaises(CustodyDenied):self.current(value)
        self.assertEqual(calls,[])
    def test_active_string_keys_and_heads_rejected_without_hooks(self):
        calls=[]
        class Text(str):
            __hash__=str.__hash__
            def __eq__(self,other):calls.append('text-eq');return str.__eq__(self,other)
        for value in ({Text('sequence'):0,'head':GENESIS},{'sequence':0,'head':Text(GENESIS)}):
            with self.assertRaises(CustodyDenied):self.current(value)
        self.assertEqual(calls,[])
    def test_adapter_denial_is_replaced_without_formatting_arguments(self):
        calls=[]
        class Active:
            def __str__(self):calls.append('str');return 'PUBLIC_FIXTURE'
            def __repr__(self):calls.append('repr');return 'PUBLIC_FIXTURE'
        for error in (CustodyDenied(Active()),RuntimeError(Active())):
            with self.assertRaisesRegex(CustodyDenied,'^JOURNAL_AUTHORITY_UNAVAILABLE$') as caught:self.current(error=error)
            self.assertTrue(caught.exception.__suppress_context__)
        self.assertEqual(calls,[])

if __name__=='__main__':unittest.main(verbosity=2)
