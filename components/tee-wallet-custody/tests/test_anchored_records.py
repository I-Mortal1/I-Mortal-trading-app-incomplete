"""Synthetic records and software data-DEK fixture; no actual migration/user data."""
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.checkpoint import CheckpointStore
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.private_records import RecordScope,PrivateRecordCodec
from imortal_custody.record_cipher import AttestedRecordCipher

class AnchoredRecordTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.anchor=CheckpointStore(self.root/'anchor',create=True,development_mode=True)
        self.anchor.enroll('a'*64,{'sequence':0,'head':GENESIS})
        self.journal=AuthorizationJournal(self.root/'records',stream='a'*64,anchor=self.anchor,bootstrap=True)
        self.allowed=True;outer=self
        class Authorizer:
            def authorize(_,scope,operation):return outer.allowed
        class Release:
            def release_record_dek(_,*,scope,operation):return b'x'*32
        self.codec=PrivateRecordCodec(authorizer=Authorizer(),cipher=AttestedRecordCipher(release_authority=Release()))
        self.repo=AnchoredPrivateRecordRepository(journal=self.journal,codec=self.codec)
        self.scope=RecordScope(*(str(uuid.uuid4()) for _ in range(3)),1,'connection')
    def tearDown(self):self.journal.close();self.anchor.close();self.tmp.cleanup()
    def next(self):return RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,2,self.scope.purpose)
    def test_restart_and_no_plaintext_in_database_or_wal(self):
        self.repo.save(self.scope,{'grant':'SYNTHETIC PRIVATE FINANCIAL RECORD'},previous_revision=0)
        self.journal.close();self.journal=AuthorizationJournal(self.root/'records',stream='a'*64,anchor=self.anchor)
        self.repo=AnchoredPrivateRecordRepository(journal=self.journal,codec=self.codec)
        self.assertEqual(self.repo.read(self.scope),{'grant':'SYNTHETIC PRIVATE FINANCIAL RECORD'})
        for p in self.root.glob('records*'):self.assertNotIn(b'SYNTHETIC PRIVATE FINANCIAL RECORD',p.read_bytes())
    def test_revision_conflicts_and_old_ciphertext_cannot_be_read(self):
        self.repo.save(self.scope,{'value':1},previous_revision=0)
        with self.assertRaises(CustodyDenied):self.repo.save(self.scope,{'value':2},previous_revision=0)
        self.repo.save(self.next(),{'value':2},previous_revision=1)
        with self.assertRaises(CustodyDenied):self.repo.read(self.scope)
        self.assertEqual(self.repo.read(self.next()),{'value':2})
    def test_database_snapshot_rollback_detected(self):
        self.repo.save(self.scope,{'value':1},previous_revision=0)
        self.journal.db.execute('PRAGMA wal_checkpoint(TRUNCATE)');shutil.copyfile(self.root/'records',self.root/'snapshot')
        self.repo.save(self.next(),{'value':2},previous_revision=1);self.journal.close()
        shutil.copyfile(self.root/'snapshot',self.root/'records')
        with self.assertRaises(CustodyDenied):self.journal=AuthorizationJournal(self.root/'records',stream='a'*64,anchor=self.anchor)
    def test_uncertain_checkpoint_never_releases_success_or_reads(self):
        original=self.anchor.compare_and_swap;self.anchor.compare_and_swap=lambda *_:False
        with self.assertRaises(CustodyDenied):self.repo.save(self.scope,{'value':1},previous_revision=0)
        self.anchor.compare_and_swap=original
        with self.assertRaises(CustodyDenied):self.repo.read(self.scope)
    def test_revoked_reads_writes_and_deletes_denied(self):
        self.repo.save(self.scope,{'value':1},previous_revision=0);self.allowed=False
        with self.assertRaises(CustodyDenied):self.repo.read(self.scope)
        with self.assertRaises(CustodyDenied):self.repo.save(self.next(),{'value':2},previous_revision=1)
        with self.assertRaises(CustodyDenied):self.repo.tombstone(self.scope)
    def test_tombstone_not_a_claim_of_key_or_backup_erasure(self):
        self.repo.save(self.scope,{'value':1},previous_revision=0)
        self.assertFalse(self.repo.tombstone(self.scope)['erasure_complete'])
        with self.assertRaises(CustodyDenied):self.repo.read(self.scope)
        with self.assertRaises(CustodyDenied):self.repo.save(self.next(),{'value':2},previous_revision=1)
    def test_tombstone_requires_exact_key_binding_and_bounded_next_revision(self):
        self.repo.save(self.scope,{'value':1},previous_revision=0)
        wrong=RecordScope(self.scope.tenant_ref,self.scope.record_ref,str(uuid.uuid4()),1,self.scope.purpose)
        with self.assertRaises(CustodyDenied):self.repo.tombstone(wrong)
        self.assertEqual(self.repo.read(self.scope),{'value':1})
        exhausted=RecordScope(self.scope.tenant_ref,self.scope.record_ref,self.scope.key_ref,2**63-1,self.scope.purpose)
        with self.assertRaisesRegex(CustodyDenied,'PRIVATE_RECORD_REVISION_EXHAUSTED'):self.repo.tombstone(exhausted)
