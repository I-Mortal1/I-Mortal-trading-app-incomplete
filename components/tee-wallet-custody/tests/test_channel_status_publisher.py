"""Signed software root/SNP fixtures and actual independently anchored journals."""
from copy import deepcopy
import unittest
from unittest.mock import patch
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.checkpoint import b64
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.channel_status_publisher import ChannelStatusPublisher,describe_publication
from imortal_custody.channel_status_service import status_slot,_record
from imortal_custody.channel_status_provenance import ChannelStatusProofIndex
from imortal_custody import channel_status_publisher as publisher_module
import test_registration_tee as tee
import test_operation_boundary as roots


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):tee.TeeTests.setUpClass()
    def setUp(self):
        self.f=tee.TeeTests();self.f.setUp();self.addCleanup(self.f.tearDown)
        self.f.anchor.enroll('9'*64,dict(sequence=0,head=GENESIS))
        self.journal=AuthorizationJournal(self.f.journal.path.parent/'status-publications',stream='9'*64,
            anchor=self.f.anchor,bootstrap=True);self.addCleanup(self.journal.close)
        self.f.anchor.enroll('8'*64,dict(sequence=0,head=GENESIS))
        self.index=AuthorizationJournal(self.f.journal.path.parent/'status-proof-index',stream='8'*64,
            anchor=self.f.anchor,bootstrap=True);self.addCleanup(self.index.close)
        self.proofs=ChannelStatusProofIndex(authority=self.f.authority,journal=self.index,status_journal=self.journal,
            operator_digest=digest(self.f.subject),publisher_workload_digest='c'*64)
        self.binding=dict(origin='https://wallet.example.invalid',release_digest='2'*64,
            policy_digest='b'*64,workload_digest='c'*64,channel_spki_digest='4'*64)
        self.slot=status_slot(self.binding)
    def prepare(self,*,state='release-approved',expected=0,previous=GENESIS,intent='5',binding=None,expires=None):
        if self.f.gate._operation is not None:self.f.gate=self.f.make_gate()
        plan=describe_publication(binding=binding or self.binding,state=state,expected_revision=expected,
            previous_digest=previous,expires_at=expires or self.f.now+20,intent_ref=intent*64,
            operator_digest=digest(self.f.subject),root_policy=self.f.gate.policy)
        challenge=self.f.gate.issue(subject=self.f.subject,operation='record.write',resource_digest=digest(plan),
            workload_digest='c'*64,policy_revision=1,grant_revision=1)
        receipt=roots.OperationTests.receipt(self.f,challenge)
        receipt['payload']['workload_digest']='c'*64;receipt['signature']=b64(self.f.key.sign(canonical(receipt['payload'])))
        return dict(plan=plan,challenge=challenge,root_receipt=receipt)
    def publisher(self):return ChannelStatusPublisher(authority=self.f.gate,journal=self.journal,
        operator_digest=digest(self.f.subject),proofs=self.proofs)
    def current(self):return self.journal.current(self.slot)
    def assert_pending_not_served(self):
        value=self.current();self.assertEqual(value['state'],'release-pending')
        request=dict(binding=self.binding,minimum_revision=1)
        with self.assertRaises(ValueError):_record(value,request,self.f.now)

    def test_root_completion_precedes_serving_approval(self):
        args=self.prepare();original=self.f.gate.finish;observed=[]
        def finish(operation,*,result_digest=None):
            if result_digest is not None:self.assert_pending_not_served();observed.append(True)
            return original(operation,result_digest=result_digest)
        with patch.object(self.f.gate,'finish',finish):result=self.publisher().publish(**args)
        self.assertEqual(observed,[True]);self.assertEqual(self.current()['state'],'release-approved')
        self.assertEqual(result['record_digest'],digest(self.current()))
        root=self.f.journal.current(args['challenge']['request_id'])
        self.assertEqual(root['state'],'signed');self.assertEqual(root['signature_digest'],result['record_digest'])

    def test_revocation_uses_next_revision_and_exact_previous_record(self):
        self.publisher().publish(**self.prepare());previous=digest(self.current())
        args=self.prepare(state='release-revoked',expected=1,previous=previous,intent='6')
        result=self.publisher().publish(**args)
        self.assertEqual(result['revision'],2);self.assertEqual(self.current()['state'],'release-revoked')

    def test_revision_is_global_across_bindings(self):
        self.publisher().publish(**self.prepare())
        binding={**self.binding,'release_digest':'7'*64}
        args=self.prepare(binding=binding,expected=1,intent='6')
        result=self.publisher().publish(**args)
        self.assertEqual(result['revision'],2);self.assertEqual(self.journal.current(status_slot(binding))['revision'],2)

    def test_stale_revision_and_previous_digest_do_not_change_record(self):
        self.publisher().publish(**self.prepare());original=deepcopy(self.current())
        args=self.prepare(expected=0,previous=digest(original),intent='6')
        with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assertEqual(self.current(),original)
        args=self.prepare(expected=1,previous=GENESIS,intent='7')
        with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assertEqual(self.current(),original)

    def test_uncommitted_root_leaves_only_nonserving_pending_record(self):
        args=self.prepare();original=self.f.gate.finish
        def finish(operation,*,result_digest=None):
            if result_digest is not None:raise CustodyDenied('synthetic commit failure')
            return original(operation)
        with patch.object(self.f.gate,'finish',finish):
            with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assert_pending_not_served()
        self.assertEqual(self.f.journal.current(args['challenge']['request_id'])['state'],'uncertain')

    def test_final_write_failure_keeps_pending_after_completed_root(self):
        args=self.prepare();original=self.journal._append;calls=[]
        def append(make):
            calls.append(True)
            if len(calls)==2:raise CustodyDenied('synthetic final write failure')
            return original(make)
        with patch.object(self.journal,'_append',append):
            with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assert_pending_not_served()
        self.assertEqual(self.f.journal.current(args['challenge']['request_id'])['state'],'signed')

    def test_unsigned_or_altered_plan_cannot_publish(self):
        args=self.prepare();args['root_receipt']['signature']=b64(b'x'*64)
        with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assertIsNone(self.current())

    def test_signed_root_cannot_authorize_changed_plan(self):
        args=self.prepare();args['plan']['state']='release-revoked'
        with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assertIsNone(self.current())

    def test_publication_cannot_outlive_root_operation(self):
        args=self.prepare(expires=self.f.now+1000)
        with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assertIsNone(self.current())

    def test_one_attempt_and_same_journal_denied(self):
        args=self.prepare();publisher=self.publisher();publisher.publish(**args)
        with self.assertRaises(CustodyDenied):publisher.publish(**args)
        with self.assertRaises(CustodyDenied):ChannelStatusPublisher(authority=self.f.make_gate(),
            journal=self.f.journal,operator_digest=digest(self.f.subject),proofs=self.proofs)

    def test_slow_completed_root_recheck_cannot_write_active_record(self):
        args=self.prepare();original=self.f.gate.revalidate_completed;tick=[1000.0];calls=[]
        def completed(operation,*,result_digest):
            result=original(operation,result_digest=result_digest);calls.append(True)
            if len(calls)==2:tick[0]=1010.0
            return result
        with patch.object(self.f.gate,'revalidate_completed',completed),patch.object(publisher_module.time,'monotonic',lambda:tick[0]):
            with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assertEqual(len(calls),2);self.assert_pending_not_served()

    def test_duplicate_global_revision_is_not_adopted(self):
        event=dict(request_id=self.slot,state='release-approved',binding=self.binding,revision=1,expires_at=1020)
        self.journal._append(lambda _:deepcopy(event))
        other={**self.binding,'release_digest':'7'*64}
        self.journal._append(lambda _:{**event,'request_id':status_slot(other),'binding':other})
        args=self.prepare(expected=1,previous=digest(event))
        with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assertEqual(self.current(),event)

    def test_uncertain_proof_anchor_cannot_activate_record(self):
        args=self.prepare();original=self.f.anchor.compare_and_swap
        def compare(stream,expected,new):
            return False if stream=='8'*64 else original(stream,expected,new)
        with patch.object(self.f.anchor,'compare_and_swap',compare):
            with self.assertRaises(CustodyDenied):self.publisher().publish(**args)
        self.assert_pending_not_served()
        self.assertEqual(self.f.journal.current(args['challenge']['request_id'])['state'],'signed')
