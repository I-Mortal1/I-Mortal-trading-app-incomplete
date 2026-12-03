"""Real SQLite journals; explicit development checkpoint, not production trust."""
import copy,tempfile,unittest
from pathlib import Path
from imortal_custody.common import CustodyDenied,digest
from imortal_custody.checkpoint import CheckpointStore
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.native_reference_registry import AnchoredNativeReferenceRegistry

class NativeReferenceRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir='/var/tmp');self.path=Path(self.tmp.name)
        self.anchor=CheckpointStore(self.path/'checkpoint',create=True,development_mode=True)
        self.stream='a'*64;self.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.journal=AuthorizationJournal(self.path/'registry',stream=self.stream,anchor=self.anchor,bootstrap=True)
        self.allowed=True;self.sealed=True;self.actions=[]
        self.registry=self.make()
    def tearDown(self):self.journal.close();self.anchor.db.close();self.tmp.cleanup()
    def make(self):
        return AnchoredNativeReferenceRegistry(journal=self.journal,engine_binding='1'*64,
            receipt_key_ref='2'*64,receipt_public_key_digest='3'*64,
            authorize=self.authorize,sealed_record_current=lambda _:self.sealed)
    def authorize(self,action,request,record):self.actions.append(action);return self.allowed
    def record(self,label='a'):
        return dict(protocol_version=1,purpose=1,engine_binding='1'*64,receipt_key_ref='2'*64,
            receipt_public_key_digest='3'*64,**{key:digest((key,label)) for key in
            ('key_ref','public_key','scope_digest','reference_envelope_digest','enrollment_operation_digest','authorization_digest')})
    def test_commit_current_and_snapshot_survive_journal_reopen(self):
        record=self.record();self.assertTrue(self.registry.commit(record))
        before=self.registry.snapshot();self.journal.close()
        self.journal=AuthorizationJournal(self.path/'registry',stream=self.stream,anchor=self.anchor)
        self.registry=self.make();self.assertTrue(self.registry.current(record));self.assertEqual(before,self.registry.snapshot())
    def test_duplicate_and_revoked_reference_never_reenroll(self):
        record=self.record();self.registry.commit(record)
        with self.assertRaises(CustodyDenied):self.registry.commit(record)
        self.registry.revoke(record)
        for method in (self.registry.commit,self.registry.current,self.registry.revoke):
            with self.assertRaises(CustodyDenied):method(record)
        self.assertEqual(self.registry.snapshot()['records'],[])
    def test_scope_envelope_and_parent_operation_bindings_cannot_be_reused(self):
        first=self.record();self.registry.commit(first);self.registry.revoke(first)
        for field in ('scope_digest','reference_envelope_digest','enrollment_operation_digest'):
            other=self.record(field);other[field]=first[field]
            with self.assertRaises(CustodyDenied):self.registry.commit(other)
    def test_full_registry_never_evicts_revoked_tombstones(self):
        for i in range(15):record=self.record(str(i));self.registry.commit(record);self.registry.revoke(record)
        with self.assertRaises(CustodyDenied):self.registry.commit(self.record('overflow'))
        self.assertEqual(self.registry.snapshot()['records'],[])
    def test_local_rollback_is_detected(self):
        self.registry.commit(self.record());self.journal.db.execute('DELETE FROM events')
        for operation in (self.registry.snapshot,lambda:self.registry.commit(self.record('b'))):
            with self.assertRaises(CustodyDenied):operation()
    def test_failed_anchor_cas_quarantines_journal_without_repair(self):
        cas=self.anchor.compare_and_swap;self.anchor.compare_and_swap=lambda *_:False
        with self.assertRaises(CustodyDenied):self.registry.commit(self.record())
        self.anchor.compare_and_swap=cas
        with self.assertRaises(CustodyDenied):self.registry.snapshot()
        with self.assertRaises(CustodyDenied):self.registry.commit(self.record('b'))
    def test_lost_acknowledgement_can_be_checked_but_not_recommitted(self):
        cas=self.anchor.compare_and_swap
        def lost(*args):cas(*args);raise RuntimeError('synthetic lost response')
        self.anchor.compare_and_swap=lost;record=self.record()
        with self.assertRaises(CustodyDenied):self.registry.commit(record)
        self.anchor.compare_and_swap=cas;self.assertTrue(self.registry.current(record))
        with self.assertRaises(CustodyDenied):self.registry.commit(record)
    def test_revocation_does_not_require_unwrap_or_current_sealed_record(self):
        record=self.record();self.registry.commit(record);self.sealed=False
        with self.assertRaises(CustodyDenied):self.registry.current(record)
        self.assertTrue(self.registry.revoke(record));self.assertEqual(self.registry.snapshot()['records'],[])
    def test_callback_cannot_mutate_committed_record_or_snapshot(self):
        record=self.record()
        def mutate(action,request,value):value.clear();return True
        self.registry.authorize=mutate;self.registry.commit(record)
        self.assertEqual(self.registry.snapshot()['records'],[record])
        result=self.registry.snapshot();result['records'][0].clear()
        self.assertTrue(self.registry.current(record))
    def test_final_revocation_withholds_commit_ack_but_keeps_burned_binding(self):
        original=self.authorize
        def revoke(action,request,value):
            if action=='current':self.allowed=False
            return original(action,request,value)
        self.registry.authorize=revoke;record=self.record()
        with self.assertRaises(CustodyDenied):self.registry.commit(record)
        self.allowed=True;self.registry.authorize=original;self.assertTrue(self.registry.current(record))
        with self.assertRaises(CustodyDenied):self.registry.commit(record)
    def test_snapshot_denies_concurrent_registry_advancement(self):
        self.registry.commit(self.record());original=self.authorize
        def advance(action,request,value):
            if action=='snapshot':
                self.registry.authorize=original;self.registry.commit(self.record('b'))
            return True
        self.registry.authorize=advance
        with self.assertRaises(CustodyDenied):self.registry.snapshot()
        self.assertEqual(len(self.registry.snapshot()['records']),2)
    def test_invalid_metadata_and_identity_fail_without_writes(self):
        for field,value in (('purpose',True),('protocol_version',True),('engine_binding','9'*64),
            ('receipt_key_ref','9'*64),('receipt_public_key_digest','9'*64),('key_ref','2'*64),
            ('public_key','0'*64),('private_key','not permitted')):
            record=self.record();record[field]=value
            with self.assertRaises(CustodyDenied):self.registry.commit(record)
        self.assertEqual(self.journal._current()[0],0)
    def test_mixed_stream_denies(self):
        self.journal.issue('b'*64,now=1)
        with self.assertRaises(CustodyDenied):self.registry.commit(self.record())
        with self.assertRaises(CustodyDenied):self.registry.snapshot()
    def test_authority_and_sealed_record_denials(self):
        record=self.record();self.allowed=False
        with self.assertRaises(CustodyDenied):self.registry.commit(record)
        self.allowed=True;self.sealed=False
        with self.assertRaises(CustodyDenied):self.registry.commit(record)
        self.assertEqual(self.journal._current()[0],0)
