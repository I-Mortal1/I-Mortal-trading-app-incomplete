"""Durable exclusion using local journals and development-only checkpoint fixture."""
from pathlib import Path
import unittest
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.exchange_outbound import ProtectedExchangeOutbound
import test_inference_operations as fixtures


class ExchangeOutboundTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.InferenceOperationTests();self.f.setUp()
        self.stream='5'*64;self.f.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.path=Path(self.f.tmp.name)/'outbound'
        self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.anchor,bootstrap=True)
        self.now=1700000000000;self.allowed=True;self.prepared=[];self.sent=[]
        outer=self
        class Enrollment:
            def is_current(_,credential,request,now):return outer.allowed and credential in ('1'*64,'2'*64)
        self.enrollment=Enrollment();self.coordinator=self.make(self.journal)

    def tearDown(self):self.journal.close();self.f.tearDown()
    def make(self,journal):return ProtectedExchangeOutbound(journal=journal,enrollment=self.enrollment,clock_ms=lambda:self.now)
    def prepare(self,*,authorize):authorize();self.prepared.append(True);return {'public':'intent-reference'}
    def send(self,prepared,*,authorize):authorize();self.sent.append(prepared);return {'id':'fixture-order'}
    def execute(self,label,*,credential='1'*64,send=None,coordinator=None):
        return (coordinator or self.coordinator).run(credential_ref=credential,request_digest=digest(label),
            prepare=self.prepare,send=send or self.send,authorize=lambda:self.allowed)

    def test_completed_request_allows_next_request_but_never_replay(self):
        self.assertEqual(self.execute('one'),{'id':'fixture-order'})
        with self.assertRaises(CustodyDenied):self.execute('one')
        self.assertEqual(self.execute('two'),{'id':'fixture-order'})
        self.assertEqual(len(self.sent),2)

    def test_second_handle_cannot_prepare_or_send_while_same_key_active(self):
        other=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.anchor)
        try:
            coordinator=self.make(other)
            def interleave(prepared,*,authorize):
                count=len(self.prepared)
                with self.assertRaises(CustodyDenied):self.execute('parallel',coordinator=coordinator)
                self.assertEqual(len(self.prepared),count)
                self.assertEqual(self.sent,[])
                return self.send(prepared,authorize=authorize)
            self.execute('first',send=interleave)
            self.execute('later',coordinator=coordinator)
            self.assertEqual(len(self.sent),2)
        finally:other.close()

    def test_different_credential_can_proceed_while_first_key_active(self):
        def interleave(prepared,*,authorize):
            self.execute('other-account',credential='2'*64)
            return self.send(prepared,authorize=authorize)
        self.execute('first',send=interleave)
        self.assertEqual(len(self.sent),2)

    def test_uncertain_send_permanently_blocks_key_after_restart_and_time_advance(self):
        def unknown(prepared,*,authorize):authorize();self.sent.append(prepared);raise RuntimeError('private transport detail')
        with self.assertRaisesRegex(CustodyDenied,'^OUTBOUND_BLOCKED_OR_UNCERTAIN_DO_NOT_RETRY$'):self.execute('unknown',send=unknown)
        self.journal.close();self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.anchor)
        self.coordinator=self.make(self.journal);self.now+=10**9
        for label in ('unknown','new-request'):
            with self.assertRaises(CustodyDenied):self.execute(label)
        self.assertEqual(len(self.sent),1)

    def test_crashed_held_reservation_has_no_expiring_lease(self):
        self.journal.acquire_exchange_lane('1'*64,digest('crash'),now_ms=self.now)
        self.now+=10**9
        with self.assertRaises(CustodyDenied):self.execute('replacement')
        self.assertEqual(self.prepared,[]);self.assertEqual(self.sent,[])

    def test_rollback_or_missing_anchor_prevents_preparation(self):
        self.execute('completed');self.journal.db.execute('DELETE FROM events')
        self.prepared=[];self.sent=[]
        with self.assertRaises(CustodyDenied):self.execute('rollback')
        self.assertEqual(self.prepared,[])

    def test_lost_acquisition_commit_reply_never_sends_and_blocks_replacement(self):
        cas=self.f.anchor.compare_and_swap
        def lost(*args):cas(*args);raise RuntimeError('lost reply')
        self.f.anchor.compare_and_swap=lost
        with self.assertRaises(CustodyDenied):self.execute('lost')
        self.f.anchor.compare_and_swap=cas
        with self.assertRaises(CustodyDenied):self.execute('replacement')
        self.assertEqual(self.prepared,[]);self.assertEqual(self.sent,[])

    def test_revocation_during_acquisition_commit_prevents_nonce_preparation(self):
        cas=self.f.anchor.compare_and_swap
        def revoke(*args):result=cas(*args);self.allowed=False;return result
        self.f.anchor.compare_and_swap=revoke
        with self.assertRaises(CustodyDenied):self.execute('revoked')
        self.assertEqual(self.prepared,[]);self.assertEqual(self.sent,[])

    def test_clock_rollback_during_completion_withholds_result_and_prevents_replay(self):
        finish=self.journal.finish_exchange_lane
        def rollback(*args,**kw):result=finish(*args,**kw);self.now-=1;return result
        self.journal.finish_exchange_lane=rollback
        with self.assertRaises(CustodyDenied):self.execute('rollback-after-send')
        self.now+=1
        with self.assertRaises(CustodyDenied):self.execute('rollback-after-send')
        self.assertEqual(len(self.sent),1)

    def test_mixed_stream_and_unenrolled_key_cannot_prepare(self):
        self.journal.issue(digest('wrong-stream'),now=1000)
        with self.assertRaises(CustodyDenied):self.execute('mixed')
        with self.assertRaises(CustodyDenied):self.execute('unknown-key',credential='3'*64)
        self.assertEqual(self.prepared,[])
