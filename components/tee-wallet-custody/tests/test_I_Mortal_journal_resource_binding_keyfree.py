"""I_Mortal public SQLite transaction binding fixtures; no keys or network."""
import sqlite3,tempfile,unittest
from pathlib import Path
from imortal_custody.journal import AuthorizationJournal,GENESIS,_configure_durability
from imortal_custody.common import CustodyDenied

class Tests(unittest.TestCase):
    def record_case(self,active):
        calls=[];source={'request_id':'3'*64,'state':'public-fixture','nested':{'value':1.25}}
        class ActiveRecord(dict):
            def items(self):calls.append('items');return super().items()
        if active:source=ActiveRecord(source)
        class Anchor:
            def __init__(self):self.value={'sequence':0,'head':GENESIS}
            def read(self,stream):return dict(self.value)
            def compare_and_swap(self,stream,old,new):
                self.value=dict(new);source['state']='changed-after-commit';source['nested']['value']=99
                return True
        with tempfile.TemporaryDirectory(prefix='I_Mortal-journal-record-')as folder:
            journal=object.__new__(AuthorizationJournal);journal.stream='1'*64;journal.anchor=Anchor()
            journal._anchor_methods=(journal.anchor.read,journal.anchor.compare_and_swap)
            journal.db=sqlite3.connect(Path(folder)/'public.sqlite',isolation_level=None)
            _configure_durability(journal.db)
            journal.db.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,head TEXT NOT NULL)')
            try:
                if active:
                    with self.assertRaises(CustodyDenied):journal._append(lambda state:source)
                    self.assertEqual(calls,[])
                    self.assertEqual(journal.db.execute('SELECT count(*) FROM events').fetchone(),(0,))
                else:
                    result=journal._append(lambda state:source)
                    self.assertEqual(result,{'request_id':'3'*64,'state':'public-fixture','nested':{'value':1.25}})
                    self.assertEqual(journal.current('3'*64),result)
                    self.assertIsNot(result,source)
            finally:journal.db.close()
    def test_active_record_rejected_before_serialization_hooks(self):self.record_case(True)
    def test_committed_record_detached_from_callback_owned_data(self):self.record_case(False)
    def test_event_factory_cannot_redirect_journal_resources(self):
        for field in ('stream','anchor','db'):
            with self.subTest(field=field),tempfile.TemporaryDirectory(prefix='I_Mortal-journal-binding-')as folder:
                class Anchor:
                    def __init__(self):self.value={'sequence':0,'head':GENESIS};self.cas_calls=0
                    def read(self,stream):return dict(self.value)
                    def compare_and_swap(self,stream,old,new):self.cas_calls+=1;self.value=dict(new);return True
                journal=object.__new__(AuthorizationJournal)
                original=sqlite3.connect(Path(folder)/'public.sqlite',isolation_level=None)
                journal.db=original;journal.stream='1'*64;journal.anchor=Anchor();anchor=journal.anchor
                journal._anchor_methods=(anchor.read,anchor.compare_and_swap)
                _configure_durability(original)
                original.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,head TEXT NOT NULL)')
                other=sqlite3.connect(Path(folder)/'other.sqlite',isolation_level=None)
                _configure_durability(other)
                other.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,payload TEXT NOT NULL,head TEXT NOT NULL)')
                def make(state):
                    if field=='db':other.execute('BEGIN IMMEDIATE')
                    setattr(journal,field,{'stream':'2'*64,'anchor':Anchor(),'db':other}[field])
                    return {'request_id':'3'*64,'state':'public-fixture'}
                try:
                    with self.assertRaises(CustodyDenied):journal._append(make)
                    self.assertFalse(original.in_transaction)
                    self.assertEqual(original.execute('SELECT count(*) FROM events').fetchone(),(0,))
                    self.assertEqual(other.execute('SELECT count(*) FROM events').fetchone(),(0,))
                    self.assertEqual(anchor.cas_calls,0)
                finally:
                    original.close();other.close()

if __name__=='__main__':unittest.main()
