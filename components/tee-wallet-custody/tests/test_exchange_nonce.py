"""Real local journals and independent development anchor, not production witness."""
from pathlib import Path
import unittest
from unittest.mock import Mock
import test_inference_operations as fixtures
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.exchange_nonce import ProtectedExchangeNonceAllocator
from imortal_custody.journal import AuthorizationJournal, GENESIS


class ExchangeNonceTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.InferenceOperationTests();self.f.setUp()
        self.stream='8'*64;self.f.anchor.enroll(self.stream,{'sequence':0,'head':GENESIS})
        self.path=Path(self.f.tmp.name)/'nonces'
        self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.anchor,bootstrap=True)
        self.now=1700000000000;self.allowed=True;self.credential='1'*64
        outer=self
        class Enrollment:
            def is_current(_,credential,request,now):return outer.allowed and credential in ('1'*64,'2'*64)
        self.enrollment=Enrollment();self.allocator=self.make()

    def tearDown(self):self.journal.close();self.f.tearDown()
    def make(self):return ProtectedExchangeNonceAllocator(journal=self.journal,enrollment=self.enrollment,clock_ms=lambda:self.now)
    def reserve(self,label,credential=None):
        return self.allocator.reserve(credential_ref=credential or self.credential,request_digest=digest(label),authorize=lambda:self.allowed)

    def test_same_millisecond_unique_strictly_increasing_values_across_restart(self):
        self.assertEqual(self.reserve('one'),str(self.now))
        self.assertEqual(self.reserve('two'),str(self.now+1))
        self.journal.close();self.journal=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.anchor)
        self.allocator=self.make()
        self.assertEqual(self.reserve('three'),str(self.now+2))

    def test_each_enrolled_credential_has_its_own_counter(self):
        self.reserve('a');self.reserve('b')
        self.assertEqual(self.reserve('c',credential='2'*64),str(self.now))
        with self.assertRaises(CustodyDenied):self.reserve('not-enrolled',credential='3'*64)

    def test_exact_request_cannot_be_reserved_twice_even_for_different_credential(self):
        self.reserve('same')
        for credential in ('1'*64,'2'*64):
            with self.assertRaises(CustodyDenied):self.reserve('same',credential=credential)

    def test_clock_rollback_denies_without_increment(self):
        self.reserve('a');self.now-=1
        with self.assertRaises(CustodyDenied):self.reserve('b')
        self.now+=1
        self.assertEqual(self.reserve('c'),str(self.now+1))

    def test_local_journal_rollback_is_detected_against_anchor(self):
        self.reserve('a');self.journal.db.execute('DELETE FROM events')
        with self.assertRaises(CustodyDenied):self.reserve('b')

    def test_uncertain_anchor_write_never_returns_nonce_or_automatically_repairs(self):
        cas=self.f.anchor.compare_and_swap
        def uncertain(*args):cas(*args);raise RuntimeError('lost response')
        self.f.anchor.compare_and_swap=uncertain
        with self.assertRaises(CustodyDenied):self.reserve('a')
        self.f.anchor.compare_and_swap=cas
        with self.assertRaises(CustodyDenied):self.reserve('a')
        self.assertEqual(self.reserve('b'),str(self.now+1))

    def test_uncommitted_anchor_update_blocks_all_further_issuance(self):
        self.f.anchor.compare_and_swap=lambda *args:False
        with self.assertRaises(CustodyDenied):self.reserve('a')
        with self.assertRaises(CustodyDenied):self.reserve('b')

    def test_revocation_during_anchor_commit_burns_nonce_without_publication(self):
        cas=self.f.anchor.compare_and_swap
        def revoke(*args):result=cas(*args);self.allowed=False;return result
        self.f.anchor.compare_and_swap=revoke
        with self.assertRaises(CustodyDenied):self.reserve('a')
        self.allowed=True;self.f.anchor.compare_and_swap=cas
        with self.assertRaises(CustodyDenied):self.reserve('a')
        self.assertEqual(self.reserve('b'),str(self.now+1))

    def test_mixed_authorization_stream_is_rejected(self):
        self.journal.issue(digest('operation'),now=1000)
        with self.assertRaises(CustodyDenied):self.reserve('a')

    def test_invalid_identifiers_boolean_clock_and_no_authorization_fail(self):
        for credential in ('raw-api-key','A'*64):
            with self.assertRaises(CustodyDenied):self.reserve('a',credential=credential)
        self.now=True
        with self.assertRaises(CustodyDenied):self.reserve('b')
        self.now=1700000000000;self.allowed=False
        with self.assertRaises(CustodyDenied):self.reserve('c')
        self.assertEqual(self.journal.db.execute('SELECT count(*) FROM events').fetchone()[0],0)

    def test_request_owned_journal_cannot_be_replaced_by_duck_typed_store(self):
        with self.assertRaises(CustodyDenied):
            ProtectedExchangeNonceAllocator(journal=Mock(),enrollment=self.enrollment,clock_ms=lambda:self.now)

    def test_two_request_owned_journal_handles_observe_one_sequence(self):
        other=AuthorizationJournal(self.path,stream=self.stream,anchor=self.f.anchor)
        try:
            allocator=ProtectedExchangeNonceAllocator(journal=other,enrollment=self.enrollment,clock_ms=lambda:self.now)
            self.assertEqual(self.reserve('first'),str(self.now))
            value=allocator.reserve(credential_ref=self.credential,request_digest=digest('second'),authorize=lambda:True)
            self.assertEqual(value,str(self.now+1))
            self.assertEqual(self.reserve('third'),str(self.now+2))
        finally:other.close()
